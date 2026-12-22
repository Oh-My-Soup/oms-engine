//! Which target a native module is published for, and whether its binary was built for that target.

use oms_contracts::{ModuleManifest, RelativeResourcePath, TargetTriple};

use super::package::current_target_triple;
use crate::error::StoreError;

const EXE_SUFFIX: &str = ".exe";

/// Prepare the manifest of a module for publishing.
///
/// `oms-module.toml` is shared by all builds of a native module, so its `target_triple` only
/// names one of them. A native module gets `target`, or the target of this program if there is
/// none, and `binary` must be an executable for it. The entrypoint of a Windows module ends in
/// `.exe`. Other modules do not depend on the system and keep the target of the manifest.
pub fn manifest_for_publishing(
    mut manifest: ModuleManifest,
    binary: &[u8],
    target: Option<TargetTriple>,
) -> Result<ModuleManifest, StoreError> {
    if !manifest.transport.is_native_rpc() {
        if let Some(target) = target.filter(|target| *target != manifest.target_triple) {
            return Err(StoreError::InvalidExecutable {
                target_triple: target.as_str().to_owned(),
                reason: format!(
                    "module '{}' is not a native program and is always published for '{}'",
                    manifest.module_id, manifest.target_triple
                ),
            });
        }
        return Ok(manifest);
    }

    let target = target.unwrap_or_else(current_target_triple);
    check_native_executable(binary, &target)?;
    if ExecutableFormat::of(&target) == ExecutableFormat::Pe {
        if let Some(entrypoint) = &mut manifest.entrypoint {
            if !has_exe_suffix(entrypoint.as_str()) {
                *entrypoint =
                    RelativeResourcePath::parse(format!("{}{EXE_SUFFIX}", entrypoint.as_str()))?;
            }
        }
    }
    manifest.target_triple = target;
    Ok(manifest)
}

/// Check that `header`, the start of a file, belongs to an executable for `target`.
///
/// The operating system is only known from the format: an ELF file does not say whether it is for
/// Linux or a BSD. The processor is not checked if it is missing in [`PROCESSORS`].
pub(crate) fn check_native_executable(
    header: &[u8],
    target: &TargetTriple,
) -> Result<(), StoreError> {
    let refuse = |reason: String| {
        Err(StoreError::InvalidExecutable {
            target_triple: target.as_str().to_owned(),
            reason,
        })
    };
    let expected = ExecutableFormat::of(target);
    let Some((format, machines)) = read_header(header) else {
        return refuse(format!(
            "it must be an executable in {} format",
            expected.name()
        ));
    };
    if format != expected {
        return refuse(format!(
            "it is in {} format, but this target needs {}; pass the target it was built for",
            format.name(),
            expected.name()
        ));
    }
    let Some(processor) = Processor::of(target) else {
        return Ok(());
    };
    if machines.contains(&processor.code(format)) {
        return Ok(());
    }
    let found = PROCESSORS
        .iter()
        .find(|known| machines.contains(&known.code(format)))
        .map_or("an unknown processor", |known| known.name);
    refuse(format!(
        "it was built for {found}, not for {}; pass the target it was built for",
        processor.name
    ))
}

fn has_exe_suffix(path: &str) -> bool {
    path.len()
        .checked_sub(EXE_SUFFIX.len())
        .and_then(|start| path.get(start..))
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(EXE_SUFFIX))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecutableFormat {
    Elf,
    MachO,
    Pe,
}

impl ExecutableFormat {
    fn of(target: &TargetTriple) -> Self {
        let mut parts = target.as_str().split('-').skip(1);
        match parts.find_map(|part| match part {
            "windows" => Some(Self::Pe),
            "apple" => Some(Self::MachO),
            _ => None,
        }) {
            Some(format) => format,
            None => Self::Elf,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Elf => "ELF",
            Self::MachO => "Mach-O",
            Self::Pe => "PE",
        }
    }
}

struct Processor {
    /// First part of the target triple.
    name: &'static str,
    /// `e_machine` of ELF.
    elf: u32,
    /// `cputype` of Mach-O.
    mach_o: u32,
    /// `Machine` of PE.
    pe: u32,
}

const PROCESSORS: [Processor; 4] = [
    Processor {
        name: "x86_64",
        elf: 62,
        mach_o: 0x0100_0007,
        pe: 0x8664,
    },
    Processor {
        name: "aarch64",
        elf: 183,
        mach_o: 0x0100_000c,
        pe: 0xaa64,
    },
    Processor {
        name: "i686",
        elf: 3,
        mach_o: 7,
        pe: 0x014c,
    },
    Processor {
        name: "armv7",
        elf: 40,
        mach_o: 12,
        pe: 0x01c4,
    },
];

impl Processor {
    fn of(target: &TargetTriple) -> Option<&'static Self> {
        let name = target.as_str().split('-').next()?;
        PROCESSORS.iter().find(|known| known.name == name)
    }

    const fn code(&self, format: ExecutableFormat) -> u32 {
        match format {
            ExecutableFormat::Elf => self.elf,
            ExecutableFormat::MachO => self.mach_o,
            ExecutableFormat::Pe => self.pe,
        }
    }
}

/// Format and processors of an executable. A universal Mach-O file has several processors.
/// Returns `None` for other files, including libraries and object files.
fn read_header(header: &[u8]) -> Option<(ExecutableFormat, Vec<u32>)> {
    const ELF_LITTLE_ENDIAN: u8 = 1;
    const ELF_EXECUTABLE: u16 = 2;
    const ELF_POSITION_INDEPENDENT: u16 = 3;
    const MACH_O_EXECUTABLE: u32 = 2;
    /// More than a universal file has. Java class files start with the same bytes and have their
    /// version, at least 45, in this place.
    const MAX_MACH_O_PROCESSORS: u32 = 16;
    const PE_EXECUTABLE: u16 = 0x0002;
    const PE_LIBRARY: u16 = 0x2000;

    match header.first_chunk::<4>()? {
        b"\x7fELF" => {
            let decode = if *header.get(5)? == ELF_LITTLE_ENDIAN {
                u16::from_le_bytes
            } else {
                u16::from_be_bytes
            };
            let kind = decode(bytes_at(header, 16)?);
            matches!(kind, ELF_EXECUTABLE | ELF_POSITION_INDEPENDENT).then_some((
                ExecutableFormat::Elf,
                vec![u32::from(decode(bytes_at(header, 18)?))],
            ))
        }
        // `MH_MAGIC` and `MH_MAGIC_64`, which are little-endian on every supported processor.
        [0xce | 0xcf, 0xfa, 0xed, 0xfe] => {
            let kind = u32::from_le_bytes(bytes_at(header, 12)?);
            (kind == MACH_O_EXECUTABLE).then_some((
                ExecutableFormat::MachO,
                vec![u32::from_le_bytes(bytes_at(header, 4)?)],
            ))
        }
        // `FAT_MAGIC` and `FAT_MAGIC_64`, which are big-endian.
        [0xca, 0xfe, 0xba, 0xbe | 0xbf] => {
            let entry_len = if *header.get(3)? == 0xbe { 20 } else { 32 };
            let count = u32::from_be_bytes(bytes_at(header, 4)?);
            if count > MAX_MACH_O_PROCESSORS {
                return None;
            }
            let machines = header
                .get(8..)?
                .chunks_exact(entry_len)
                .take(usize::try_from(count).ok()?)
                .map(|entry| bytes_at(entry, 0).map(u32::from_be_bytes))
                .collect::<Option<Vec<_>>>()?;
            Some((ExecutableFormat::MachO, machines))
        }
        [b'M', b'Z', ..] => {
            let start = usize::try_from(u32::from_le_bytes(bytes_at(header, 0x3c)?)).ok()?;
            let pe_header = header.get(start..)?.strip_prefix(b"PE\0\0")?;
            let flags = u16::from_le_bytes(bytes_at(pe_header, 18)?);
            (flags & PE_EXECUTABLE != 0 && flags & PE_LIBRARY == 0).then_some((
                ExecutableFormat::Pe,
                vec![u32::from(u16::from_le_bytes(bytes_at(pe_header, 0)?))],
            ))
        }
        _ => None,
    }
}

fn bytes_at<const N: usize>(bytes: &[u8], start: usize) -> Option<[u8; N]> {
    bytes.get(start..)?.first_chunk().copied()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn triple(name: &str) -> TargetTriple {
        TargetTriple::new(name).unwrap()
    }

    fn elf(kind: u8, machine: u8) -> Vec<u8> {
        let mut bytes = b"\x7fELF\x02\x01\x01".to_vec();
        bytes.resize(16, 0);
        bytes.extend([kind, 0, machine, 0]);
        bytes
    }

    fn mach_o(kind: u8, cpu: u32) -> Vec<u8> {
        let mut bytes = vec![0xcf, 0xfa, 0xed, 0xfe];
        bytes.extend(cpu.to_le_bytes());
        bytes.extend([0, 0, 0, 0, kind, 0, 0, 0]);
        bytes
    }

    fn universal(cpus: &[u32]) -> Vec<u8> {
        let mut bytes = vec![
            0xca,
            0xfe,
            0xba,
            0xbe,
            0,
            0,
            0,
            u8::try_from(cpus.len()).unwrap(),
        ];
        for cpu in cpus {
            bytes.extend(cpu.to_be_bytes());
            bytes.extend([0; 16]);
        }
        bytes
    }

    fn pe(machine: u16, flags: u16) -> Vec<u8> {
        let mut bytes = b"MZ".to_vec();
        bytes.resize(0x3c, 0);
        bytes.extend(128_u32.to_le_bytes());
        bytes.resize(128, 0);
        bytes.extend(b"PE\0\0");
        bytes.extend(machine.to_le_bytes());
        bytes.extend([0; 16]);
        bytes.extend(flags.to_le_bytes());
        bytes
    }

    #[test]
    fn a_binary_only_passes_for_its_own_target() {
        let binaries = [
            ("x86_64-unknown-linux-gnu", elf(3, 62)),
            ("aarch64-unknown-linux-musl", elf(2, 183)),
            ("x86_64-apple-darwin", mach_o(2, 0x0100_0007)),
            ("aarch64-apple-darwin", mach_o(2, 0x0100_000c)),
            ("x86_64-pc-windows-msvc", pe(0x8664, 0x0022)),
            ("aarch64-pc-windows-msvc", pe(0xaa64, 0x0022)),
        ];
        for (target, _) in &binaries {
            for (built_for, binary) in &binaries {
                assert_eq!(
                    check_native_executable(binary, &triple(target)).is_ok(),
                    target == built_for,
                    "{built_for} as {target}"
                );
            }
        }
        let both = universal(&[0x0100_0007, 0x0100_000c]);
        assert!(check_native_executable(&both, &triple("x86_64-apple-darwin")).is_ok());
        assert!(check_native_executable(&both, &triple("aarch64-apple-darwin")).is_ok());
        assert!(check_native_executable(&both, &triple("i686-apple-darwin")).is_err());
    }

    #[test]
    fn other_files_are_not_executables() {
        let mut java_class = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 65];
        java_class.resize(2048, 0);
        for (target, file) in [
            ("x86_64-unknown-linux-gnu", b"#!/bin/sh\n".to_vec()),
            ("x86_64-unknown-linux-gnu", Vec::new()),
            ("x86_64-unknown-linux-gnu", b"\x7fELF".to_vec()),
            ("x86_64-unknown-linux-gnu", elf(1, 62)),
            ("x86_64-apple-darwin", mach_o(6, 0x0100_0007)),
            ("x86_64-apple-darwin", java_class),
            ("x86_64-pc-windows-msvc", b"MZ".to_vec()),
            ("x86_64-pc-windows-msvc", pe(0x8664, 0x2022)),
        ] {
            assert!(
                check_native_executable(&file, &triple(target)).is_err(),
                "{target}: {file:?}"
            );
        }
    }

    fn manifest(transport: &str, trust_class: &str, target: &str) -> ModuleManifest {
        ModuleManifest::from_toml_str(&format!(
            r#"manifest_schema_version = "0.1.0"
module_id = "oms/tool"
publisher_id = "oms-dev"
module_package_version = "0.1.0"
target_triple = "{target}"
transport = "{transport}"
trust_class = "{trust_class}"
entrypoint = "bin/tool"

[[interfaces]]
slot = "tool"
version_range = "^0.1.0"
"#
        ))
        .unwrap()
    }

    #[test]
    fn a_native_module_is_published_for_the_target_of_its_binary() {
        let native = || {
            manifest(
                "native_rpc_stdio",
                "confined_native",
                "x86_64-unknown-linux-gnu",
            )
        };
        let entrypoint = |manifest: &ModuleManifest| manifest.entrypoint.clone().unwrap();

        let own_program = fs::read(std::env::current_exe().unwrap()).unwrap();
        let own = manifest_for_publishing(native(), &own_program, None).unwrap();
        assert_eq!(own.target_triple, current_target_triple());

        let windows = triple("x86_64-pc-windows-msvc");
        let program = pe(0x8664, 0x0022);
        let published = manifest_for_publishing(native(), &program, Some(windows.clone())).unwrap();
        assert_eq!(published.target_triple, windows);
        assert_eq!(entrypoint(&published).as_str(), "bin/tool.exe");
        let again = manifest_for_publishing(published, &program, Some(windows)).unwrap();
        assert_eq!(entrypoint(&again).as_str(), "bin/tool.exe");

        let mac = triple("aarch64-apple-darwin");
        let published =
            manifest_for_publishing(native(), &mach_o(2, 0x0100_000c), Some(mac.clone())).unwrap();
        assert_eq!(published.target_triple, mac);
        assert_eq!(entrypoint(&published).as_str(), "bin/tool");
        assert!(manifest_for_publishing(native(), &program, Some(mac)).is_err());
    }

    #[test]
    fn a_component_keeps_its_portable_target() {
        let component = || manifest("wasm_component", "confined_component", "wasm32-wasip2");
        assert_eq!(
            manifest_for_publishing(component(), b"\0asm", None).unwrap(),
            component()
        );
        let native = triple("x86_64-unknown-linux-gnu");
        assert!(manifest_for_publishing(component(), b"\0asm", Some(native)).is_err());
    }
}
