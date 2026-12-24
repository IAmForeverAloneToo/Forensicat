//! Live data: what a running system reported about itself (processes,
//! sockets, services and so on), as JSON Lines. The collectors write it
//! (pounce, on Windows and Linux) and the parser reads it.
//! docs/live-data-format.md describes every record and field.
//!
//! One file holds one list. Its first line is a [`Header`], its last an
//! [`End`]; between them come the list's records and, for things that could
//! not be read, [`Problem`] lines. A file without its end line was cut off.
//!
//! Three rules keep a missing value from being misread:
//! - a field that does not apply, or that the system has no value for, is
//!   left out;
//! - a field that has a value the collector could not read is left out and
//!   named in the record's `unread`, with the reason;
//! - text that is not valid Unicode is written with U+FFFD in place of the
//!   bad parts, and its field is named in `lossy` with the original units in
//!   hexadecimal.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The first line's `format`. A new optional field or list does not change
/// it; anything an existing reader would misread does.
pub const FORMAT: &str = "forensicat.live/1";

/// A line longer than this is refused by the reader.
pub const MAX_LINE: usize = 16 << 20;

/// Field name to the reason its value could not be read.
pub type Unread = BTreeMap<String, String>;
/// Field name to the original bytes, in hexadecimal.
pub type Lossy = BTreeMap<String, String>;

macro_rules! lists {
    ($($(#[$m:meta])* $variant:ident = $name:literal => $ty:ty),+ $(,)?) => {
        /// The lists a live-data file can hold.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum List { $($(#[$m])* $variant),+ }

        impl List {
            pub const ALL: &'static [List] = &[$(List::$variant),+];

            /// The name used in the file and in target lists.
            pub fn name(self) -> &'static str {
                match self { $(List::$variant => $name),+ }
            }

            pub fn from_name(s: &str) -> Option<List> {
                match s { $($name => Some(List::$variant),)+ _ => None }
            }

            /// Whether `v` is a record of this list: the required fields are
            /// there and every known field has its type.
            fn check(self, v: &Value) -> Result<(), serde_json::Error> {
                match self { $(List::$variant => <$ty>::deserialize(v).map(|_| ())),+ }
            }
        }

        $(impl Record for $ty {
            const LIST: List = List::$variant;
            fn unread(&self) -> &Unread { &self.unread }
        })+
    };
}

/// A record type and the list it belongs to.
pub trait Record: Serialize + DeserializeOwned {
    const LIST: List;
    /// The fields whose values could not be read.
    fn unread(&self) -> &Unread;
}

lists! {
    /// Running processes.
    Process = "process" => Process,
    /// Executable files loaded by each process.
    Module = "module" => Module,
    /// Network sockets with the process that owns each.
    Socket = "socket" => Socket,
    /// Named pipes.
    NamedPipe = "named_pipe" => NamedPipe,
    /// Services, and on Windows drivers registered as services.
    Service = "service" => Service,
    /// Code loaded in the kernel (Windows drivers, Linux modules).
    KernelModule = "kernel_module" => KernelModule,
    /// WMI permanent event subscriptions: filters, consumers and bindings.
    WmiSubscription = "wmi_subscription" => WmiSubscription,
    /// Microsoft Defender's status, settings and detections.
    Defender = "defender" => WmiObject,
    /// Installed software.
    Software = "software" => Software,
    /// Installed Windows updates.
    Hotfix = "hotfix" => Hotfix,
    /// Volume shadow copies.
    ShadowCopy = "shadow_copy" => ShadowCopy,
    /// Files, pipes and other things each process has open (Linux).
    OpenFile = "open_file" => OpenFile,
    /// Unix domain sockets (Linux).
    UnixSocket = "unix_socket" => UnixSocket,
    /// Sockets that see whole network packets, as a sniffer's do (Linux).
    PacketSocket = "packet_socket" => PacketSocket,
    /// Programs loaded into the kernel's BPF machine (Linux).
    BpfProgram = "bpf_program" => BpfProgram,
    /// Containers, whichever program runs them (Linux).
    Container = "container" => Container,
    /// Facts about the program files the other lists name.
    File = "file" => FileFacts,
}

// ------------------------------------------------------------------ lines

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub format: String,
    pub list: List,
    /// `windows` or `linux`.
    pub platform: String,
    pub host: String,
    /// When the list was read from the system, before anything was added to
    /// it from files.
    pub taken_utc: String,
    /// When the system started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_utc: Option<String>,
    pub collector: CollectorRef,
    /// The account and session the collector ran in. Some lists show only
    /// what that account may see.
    pub collected_as: CollectedAs,
    /// The system interface the list came from.
    pub method: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorRef {
    pub name: String,
    pub version: String,
    /// The collector's own process, which is in the process list too.
    pub pid: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectedAs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<u32>,
    /// Administrator rights in effect, or root.
    pub elevated: bool,
}

/// Something the list should have held but could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// What it concerns, as record fields (`{"pid": 4}`); empty for the list.
    pub about: Map<String, Value>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    pub records: u64,
    pub problems: u64,
    pub finished_utc: String,
}

// ---------------------------------------------------------------- records

/// An account: a SID on Windows, a numeric user ID on Linux.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// `DOMAIN\name` or `name`; left out when the system has no name for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParentStatus {
    /// Running, and it started before this process.
    Running,
    /// No process has that ID now.
    Exited,
    /// Another process that started later has the ID now, so the real
    /// parent has exited.
    IdReused,
    /// A process has the ID, but one of the two start times is not known.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Parent {
    pub pid: u32,
    pub status: ParentStatus,
    /// For `running` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_utc: Option<String>,
}

/// One running process. `pid` with `start_utc` identifies it: the ID alone
/// is reused.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Process {
    pub pid: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Parent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
    /// SHA-256 of the file now at `image_path`; on Linux of the program that
    /// is running, even when its file is gone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_sha256: Option<String>,
    /// As the process was started. May hold passwords.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<u32>,
    /// The logon it belongs to, as event 4624 writes it (`0x3e7`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logon_id: Option<String>,
    /// `untrusted`, `low`, `medium`, `medium_plus`, `high`, `system`,
    /// `protected`, or the number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elevated: Option<bool>,
    /// The program's own architecture: `x64`, `x86`, `arm64`, `arm`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /// Windows' protection level, for a protected process:
    /// `wintcb`, `wintcb_light`, `windows`, `windows_light`,
    /// `antimalware_light`, `lsa_light`, `codegen_light`, `authenticode`,
    /// `ppl_app`, or the number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handles: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_user_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_kernel_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    // Linux from here on
    /// The program's file has been deleted or replaced since the start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_deleted: Option<bool>,
    /// The arguments one by one, when `command_line` alone does not tell where
    /// each ends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<String>,
    /// The account that started it, when that is not `user`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub real_user: Option<Account>,
    /// The account that logged in to the session it comes from, whatever it
    /// became since (`sudo`, `su`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_user: Option<Account>,
    /// Its group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Group>,
    /// Effective capabilities, `0x` and hexadecimal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<String>,
    /// `running`, `sleeping`, `disk_sleep`, `stopped`, `traced`, `zombie`,
    /// `dead`, `idle`, or the kernel's letter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Code of the kernel itself, not a program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_thread: Option<bool>,
    /// Process group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_group: Option<u32>,
    /// `pts/0`, `tty1`, or `major:minor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<String>,
    /// The process that traces it (a debugger, or injected code).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traced_by: Option<u32>,
    /// Its root folder, when that is not `/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_directory: Option<String>,
    /// The container its control group names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    /// Its control group, which under systemd names its unit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_group: Option<String>,
    /// Its ID inside its own PID namespace, when that is another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_pid: Option<u32>,
    /// Namespace (`mnt`, `net`, `pid`, `user`) to its number.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub namespaces: BTreeMap<String, u64>,
    /// Memory it can run code from that no file is behind: made by a
    /// just-in-time compiler, unpacked, or injected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unbacked_code: Vec<Region>,
    /// Environment variables whose values are kept.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment: BTreeMap<String, String>,
    /// Names of the other environment variables: their values can be secrets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environment_withheld: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

/// The process a socket or module belongs to, matched in the process list
/// taken in the same pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Module {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_utc: Option<String>,
    pub path: String,
    /// Load address, `0x` and hexadecimal.
    pub base: String,
    pub size_bytes: u64,
    /// The file has been deleted or replaced since it was loaded (Linux).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socket {
    /// `tcp` or `udp`; on Linux also `udplite`, `raw` and `icmp`.
    pub protocol: String,
    /// `ipv4` or `ipv6`.
    pub family: String,
    /// An IPv6 address with a scope carries it after `%`.
    pub local_address: String,
    pub local_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    /// TCP only: `listen`, `syn_sent`, `syn_received`, `established`,
    /// `fin_wait_1`, `fin_wait_2`, `close_wait`, `closing`, `last_ack`,
    /// `time_wait`, `closed`, `delete_tcb`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Left out when the system names no owner (a closed connection's
    /// `time_wait`, for one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_utc: Option<String>,
    /// The service or program Windows names as the owner inside the process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_module: Option<String>,
    // Linux from here on
    /// For `raw`: the IP protocol it receives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_protocol: Option<u8>,
    /// Other processes that hold the same socket.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_pids: Vec<u32>,
    /// The account that opened it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<Account>,
    /// The socket's number, which `open_file` records have too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inode: Option<u64>,
    /// The network namespace it is in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_namespace: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedPipe {
    pub name: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `own_process`, `share_process`, `kernel_driver`, `file_system_driver`,
    /// `recognizer_driver`, `adapter`, `user_own_process`,
    /// `user_share_process`, either with `_instance` for one user's copy, or
    /// the number.
    pub service_type: String,
    /// It belongs to an app package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packaged: Option<bool>,
    /// `running`, `stopped`, `start_pending`, `stop_pending`, `paused`,
    /// `pause_pending`, `continue_pending`; `not_listed` when the system's
    /// configuration describes it but its service manager does not list it.
    pub state: String,
    /// `boot`, `system`, `automatic`, `manual`, `disabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delayed_start: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// The account it runs as, or for a driver the object name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// The command line as registered. May hold passwords.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// The program file worked out from `command`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_sha256: Option<String>,
    /// The DLL a shared host process loads for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_dll: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_dll_sha256: Option<String>,
    /// The program run when the service fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_command: Option<String>,
    /// How many start or stop triggers it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triggers: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    /// Last write time of the service's registry key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_modified_utc: Option<String>,
    // Linux from here on
    /// The unit file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_file: Option<String>,
    /// Files that change the unit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drop_ins: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelModule {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    pub size_bytes: u64,
    /// Position in the kernel's load order, from 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_order: Option<u32>,
    // Linux from here on
    /// `live`, `loading`, `unloading`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Modules that use it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub used_by: Vec<String>,
    /// The kernel's letters for what is unusual about it: `O` out of tree, `E`
    /// unsigned, `P` proprietary, `F` forced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint: Option<String>,
    /// The checksum of its source that the build put in it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_version: Option<String>,
    /// `false`: the kernel has a folder for it under `/sys/module` and does
    /// not list it in `/proc/modules`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listed: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WmiPart {
    Filter,
    Consumer,
    Binding,
}

/// One object of a subscription. A binding ties a filter (when) to a
/// consumer (what runs).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WmiSubscription {
    pub part: WmiPart,
    pub namespace: String,
    pub class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The account that created it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator: Option<Account>,
    /// The object's path inside its namespace, which bindings refer to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_path: Option<String>,
    /// Every property with a value, as WMI gives it.
    pub properties: Map<String, Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

/// An object of any WMI class, kept as WMI gives it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WmiObject {
    pub namespace: String,
    pub class: String,
    pub properties: Map<String, Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Software {
    /// Left out when the installer recorded none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// As the installer recorded it, in whatever form it chose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall_command: Option<String>,
    /// `machine` or `user`.
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<Account>,
    /// `x64` or `x86`, from the registry view, or the package's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /// Marked so that Windows' list of installed programs leaves it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    /// `registry_uninstall`, or on Linux the package manager.
    pub source: String,
    /// The registry key or package ID.
    pub key: String,
    /// Last write time of the registry key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_modified_utc: Option<String>,
    /// What the package manager says of it, when that is not plainly installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hotfix {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_by: Option<String>,
    /// As Windows gives it: Microsoft documents more than one form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_on: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowCopy {
    pub id: String,
    pub volume: String,
    pub device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_utc: Option<String>,
    /// Made by the collector for this run.
    pub own: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_accessible: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

/// A part of a process's memory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Region {
    /// Address, `0x` and hexadecimal.
    pub base: String,
    pub size_bytes: u64,
    /// What the process may do there: `r-x`, `rwx`.
    pub access: String,
    /// What the kernel or the process calls it: `[heap]`, `[anon:name]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// A group on Linux.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub gid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Something a process has open.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenFile {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_utc: Option<String>,
    pub fd: u32,
    /// `file`, `memory` (a file that exists in memory only), `socket`, `pipe`,
    /// `kernel` (`anon_inode`), or the word the kernel uses.
    pub kind: String,
    /// The path, or what the kernel calls it.
    pub path: String,
    /// `read`, `write` or `read_write`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
    /// The file has no name any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted: Option<bool>,
    /// For a socket or pipe: the number both ends' records have.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inode: Option<u64>,
    /// For a deleted file: how much it holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

/// A Unix domain socket.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnixSocket {
    /// `stream`, `datagram` or `seqpacket`.
    pub socket_type: String,
    /// `listen`, `unconnected`, `connecting`, `connected`, `disconnecting`.
    pub state: String,
    pub inode: u64,
    /// Its path. A name in the abstract namespace begins with `@`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// A process that holds it. Left out when none was found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_utc: Option<String>,
    /// Other processes that hold it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_pids: Vec<u32>,
    /// The network namespace it is in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_namespace: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

/// A packet socket: it receives whole frames, whoever they are for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketSocket {
    /// `raw` or `datagram`.
    pub socket_type: String,
    /// The Ethernet protocol it receives, `0x0003` for all of them.
    pub protocol: String,
    pub inode: u64,
    /// The interface it is bound to: its name, or its number when the name is
    /// not known. Left out for all of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// A process that holds it. Left out when none was found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_utc: Option<String>,
    /// Other processes that hold it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_pids: Vec<u32>,
    /// The account that opened it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<Account>,
    /// The network namespace it is in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_namespace: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

/// A BPF program loaded in the kernel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BpfProgram {
    pub id: u32,
    /// `kprobe`, `tracepoint`, `xdp`, `cgroup_skb` and so on, or the number.
    pub program_type: String,
    /// A hash of its instructions, 16 hexadecimal digits.
    pub tag: String,
    /// At most 15 characters, as its loader gave it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// When it was loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_utc: Option<String>,
    /// The account that loaded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<Account>,
    /// Size of its translated instructions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u32>,
    /// The BPF maps it uses, by ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub maps: Vec<u32>,
    /// Processes that hold it. None for one that is pinned or attached only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pids: Vec<u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

/// A container, as the files of the program that runs it describe it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Container {
    /// `docker`, `podman`, `cri-o` or `containerd`.
    pub engine: String,
    pub id: String,
    /// Name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Image, as it was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Image ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    /// For a rootless container: whose it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<Account>,
    /// `running`, `paused`, `restarting`, `created`, `exited`, `dead`, or
    /// `not_running` when only that is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Its first process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// How it ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    /// When it was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_utc: Option<String>,
    /// When it last started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_utc: Option<String>,
    /// When it last ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_utc: Option<String>,
    /// What it runs. May hold passwords.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// It has every right root has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privileged: Option<bool>,
    /// Capabilities given to it beyond the usual ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities_added: Vec<String>,
    /// Namespaces it shares with the host: `net`, `pid`, `ipc`, `uts`, `user`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_namespaces: Vec<String>,
    /// Host folders and volumes it sees: `source:destination:rw` or `:ro`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<String>,
    /// Ports it publishes: `0.0.0.0:8080->80/tcp`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
    /// Network mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_mode: Option<String>,
    /// When it is started again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_policy: Option<String>,
    /// Kubernetes pod, `namespace/name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    /// The file this came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

/// One program file, listed once however many lists name it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFacts {
    pub path: String,
    /// The lists that name it: `process`, `module`, `service`,
    /// `kernel_module`.
    pub named_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// For matching Amcache and other records that hold only SHA-1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    // The version resource in the file itself, as the program's maker wrote it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_version: Option<String>,
    /// The resource's binary file version, `10.0.12345.678`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_name: Option<String>,
    // Linux from here on
    /// When its owner, mode, content or name last changed (ctime).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_utc: Option<String>,
    /// Owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Account>,
    /// Group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Group>,
    /// Permissions in octal, `0755`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Inode number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inode: Option<u64>,
    /// Device of its file system, `major:minor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Read through a process that still uses it: it has no name any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted: Option<bool>,
    /// The mount namespace `path` is in, when that is not the collector's: a
    /// container has its own `/usr/bin/bash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_namespace: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread: Unread,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lossy: Lossy,
}

// ---------------------------------------------------------------- helpers

/// UTC time from a Windows FILETIME, with its seven decimals. `None` for 0
/// and for values no calendar date fits.
pub fn filetime_utc(ft: u64) -> Option<String> {
    const TO_UNIX: i128 = 116_444_736_000_000_000;
    if ft == 0 {
        return None;
    }
    let ts = jiff::Timestamp::from_nanosecond((ft as i128 - TO_UNIX) * 100).ok()?;
    let s = ts.strftime("%Y-%m-%dT%H:%M:%S").to_string();
    Some(format!("{s}.{:07}Z", ft % 10_000_000))
}

/// Text from UTF-16 units, noting in `lossy` when it is not valid.
pub fn utf16_text(units: &[u16], field: &str, lossy: &mut Lossy) -> String {
    match String::from_utf16(units) {
        Ok(s) => s,
        Err(_) => {
            let hex = units.iter().map(|u| format!("{u:04x}")).collect();
            lossy.insert(field.into(), hex);
            String::from_utf16_lossy(units)
        }
    }
}

/// Text from bytes meant as UTF-8, noting in `lossy` when it is not valid.
pub fn utf8_text(bytes: &[u8], field: &str, lossy: &mut Lossy) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => {
            let hex = bytes.iter().map(|b| format!("{b:02x}")).collect();
            lossy.insert(field.into(), hex);
            String::from_utf8_lossy(bytes).into_owned()
        }
    }
}

// ----------------------------------------------------------------- writer

#[derive(Serialize)]
struct Line<'a, T> {
    record: &'a str,
    #[serde(flatten)]
    body: &'a T,
}

/// Writes one live-data file. [`Writer::finish`] must be called: a file
/// without its end line reads as cut off.
pub struct Writer<W: Write> {
    out: W,
    list: List,
    records: u64,
    problems: u64,
}

impl<W: Write> Writer<W> {
    pub fn new(out: W, header: &Header) -> io::Result<Self> {
        let mut w = Writer {
            out,
            list: header.list,
            records: 0,
            problems: 0,
        };
        w.line("header", header)?;
        Ok(w)
    }

    fn line<T: Serialize>(&mut self, record: &str, body: &T) -> io::Result<()> {
        serde_json::to_writer(&mut self.out, &Line { record, body })?;
        self.out.write_all(b"\n")
    }

    /// Add one record. It must be of the header's list.
    pub fn add<R: Record>(&mut self, r: &R) -> io::Result<()> {
        if R::LIST != self.list {
            return Err(io::Error::other(format!(
                "a {} record in a {} list",
                R::LIST.name(),
                self.list.name()
            )));
        }
        self.line(self.list.name(), r)?;
        self.records += 1;
        Ok(())
    }

    pub fn problem(&mut self, about: Map<String, Value>, message: &str) -> io::Result<()> {
        self.line(
            "problem",
            &Problem {
                about,
                message: message.into(),
            },
        )?;
        self.problems += 1;
        Ok(())
    }

    pub fn finish(mut self, finished_utc: &str) -> io::Result<(W, End)> {
        let end = End {
            records: self.records,
            problems: self.problems,
            finished_utc: finished_utc.into(),
        };
        self.line("end", &end)?;
        self.out.flush()?;
        Ok((self.out, end))
    }
}

// ----------------------------------------------------------------- reader

/// Whether a file starting with `head` is live data.
pub fn is_live_data(head: &[u8]) -> bool {
    head.starts_with(b"{\"record\":\"header\",\"format\":\"forensicat.live/")
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    /// A record, checked against its list's type. Unknown fields are kept.
    Record(Map<String, Value>),
    Problem(Problem),
}

/// What is wrong with a live-data file, and the line (from 1) it is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadError {
    pub line: u64,
    /// Reading can go on with the next line.
    pub recoverable: bool,
    pub message: String,
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ReadError {}

/// Reads one live-data file, line by line. After the last item,
/// [`Reader::next_item`] returns `None` when the end line was there and its
/// counts match, and an error otherwise.
#[derive(Debug)]
pub struct Reader<R: BufRead> {
    input: R,
    line: u64,
    header: Header,
    records: u64,
    problems: u64,
    bad: u64,
    end: Option<End>,
    done: bool,
}

impl<R: BufRead> Reader<R> {
    pub fn new(mut input: R) -> Result<Self, ReadError> {
        let err = |message: String| ReadError {
            line: 1,
            recoverable: false,
            message,
        };
        let line = match read_line(&mut input).map_err(|e| err(e.to_string()))? {
            Some(Ok(l)) => l,
            Some(Err(m)) => return Err(err(m)),
            None => return Err(err("the file is empty".into())),
        };
        let mut v = object(&line).map_err(err)?;
        if v.remove("record") != Some(Value::from("header")) {
            return Err(err("the first line is not a live-data header".into()));
        }
        match v.get("format").and_then(Value::as_str) {
            Some(FORMAT) => {}
            Some(f) => return Err(err(format!("format {f:?} is not {FORMAT:?}"))),
            None => return Err(err("the header names no format".into())),
        }
        let header: Header =
            serde_json::from_value(Value::Object(v)).map_err(|e| err(format!("header: {e}")))?;
        Ok(Reader {
            input,
            line: 1,
            header,
            records: 0,
            problems: 0,
            bad: 0,
            end: None,
            done: false,
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The end line, once it has been read.
    pub fn end(&self) -> Option<&End> {
        self.end.as_ref()
    }

    /// The line the last item came from, from 1.
    pub fn line(&self) -> u64 {
        self.line
    }

    pub fn next_item(&mut self) -> Option<Result<Item, ReadError>> {
        if self.done {
            return None;
        }
        self.line += 1;
        let read = read_line(&mut self.input);
        let line = match read {
            Ok(Some(Ok(l))) => l,
            Ok(Some(Err(m))) => return self.bad_line(m),
            Ok(None) => {
                self.done = true;
                return Some(Err(self.error(
                    false,
                    format!(
                        "no end line: the file was cut off after {} record(s)",
                        self.records
                    ),
                )));
            }
            Err(e) => {
                self.done = true;
                return Some(Err(self.error(false, e.to_string())));
            }
        };
        let mut v = match object(&line) {
            Ok(v) => v,
            Err(m) => return self.bad_line(m),
        };
        let record = match v.remove("record") {
            Some(Value::String(s)) => s,
            _ => return self.bad_line("no record type".into()),
        };
        match record.as_str() {
            "problem" => match serde_json::from_value(Value::Object(v)) {
                Ok(p) => {
                    self.problems += 1;
                    Some(Ok(Item::Problem(p)))
                }
                Err(e) => self.bad_line(format!("problem: {e}")),
            },
            "end" => {
                self.done = true;
                let end: End = match serde_json::from_value(Value::Object(v)) {
                    Ok(e) => e,
                    Err(e) => return Some(Err(self.error(false, format!("end line: {e}")))),
                };
                let (r, p) = (end.records, end.problems);
                self.end = Some(end);
                // a line already reported as bad explains a difference
                if self.bad == 0 && (r, p) != (self.records, self.problems) {
                    return Some(Err(self.error(
                        false,
                        format!(
                            "the end line counts {r} record(s) and {p} problem(s), the file has {} and {}",
                            self.records, self.problems
                        ),
                    )));
                }
                match read_line(&mut self.input) {
                    Ok(None) => None,
                    _ => {
                        self.line += 1;
                        Some(Err(self.error(false, "data after the end line".into())))
                    }
                }
            }
            name if name == self.header.list.name() => {
                let v = Value::Object(v);
                if let Err(e) = self.header.list.check(&v) {
                    return self.bad_line(format!("{name}: {e}"));
                }
                self.records += 1;
                match v {
                    Value::Object(m) => Some(Ok(Item::Record(m))),
                    _ => unreachable!(),
                }
            }
            other => self.bad_line(format!(
                "a {other:?} record in a {} list",
                self.header.list.name()
            )),
        }
    }

    fn error(&self, recoverable: bool, message: String) -> ReadError {
        ReadError {
            line: self.line,
            recoverable,
            message,
        }
    }

    fn bad_line(&mut self, message: String) -> Option<Result<Item, ReadError>> {
        self.bad += 1;
        Some(Err(self.error(true, message)))
    }
}

fn object(line: &[u8]) -> Result<Map<String, Value>, String> {
    match serde_json::from_slice(line) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err("not a JSON object".into()),
        Err(e) => Err(format!("not JSON: {e}")),
    }
}

/// One line without its newline; `Err` inside for a line over [`MAX_LINE`]
/// (skipped to its end, never held whole).
#[allow(clippy::type_complexity)]
fn read_line<R: BufRead>(r: &mut R) -> io::Result<Option<Result<Vec<u8>, String>>> {
    let mut line = Vec::new();
    let mut over = false;
    let mut any = false;
    loop {
        let buf = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            break;
        }
        any = true;
        let (take, found) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i, true),
            None => (buf.len(), false),
        };
        if over || line.len() + take > MAX_LINE {
            over = true;
            line = Vec::new();
        } else {
            line.extend_from_slice(&buf[..take]);
        }
        r.consume(take + found as usize);
        if found {
            break;
        }
    }
    Ok(match (any, over) {
        (false, _) => None,
        (true, true) => Some(Err(format!("longer than {MAX_LINE} bytes"))),
        (true, false) => Some(Ok(line)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn header(list: List) -> Header {
        Header {
            format: FORMAT.into(),
            list,
            platform: "windows".into(),
            host: "HOST".into(),
            taken_utc: "2026-01-01T00:00:00Z".into(),
            boot_utc: None,
            collector: CollectorRef {
                name: "pounce".into(),
                version: "0".into(),
                pid: 1,
            },
            collected_as: CollectedAs::default(),
            method: "test".into(),
        }
    }

    fn sample() -> Vec<u8> {
        let mut w = Writer::new(Vec::new(), &header(List::NamedPipe)).unwrap();
        for n in ["a", "b"] {
            w.add(&NamedPipe {
                name: n.into(),
                ..Default::default()
            })
            .unwrap();
        }
        let about = json!({"pid": 4}).as_object().unwrap().clone();
        w.problem(about, "access denied").unwrap();
        w.finish("2026-01-01T00:00:01Z").unwrap().0
    }

    fn read(b: &[u8]) -> (Vec<Item>, Vec<ReadError>) {
        let mut r = Reader::new(b).unwrap();
        let (mut ok, mut bad) = (Vec::new(), Vec::new());
        while let Some(i) = r.next_item() {
            match i {
                Ok(i) => ok.push(i),
                Err(e) => bad.push(e),
            }
        }
        (ok, bad)
    }

    #[test]
    fn round_trip() {
        let b = sample();
        assert!(is_live_data(&b));
        let (ok, bad) = read(&b);
        assert!(bad.is_empty(), "{bad:?}");
        assert_eq!(ok.len(), 3);
        assert_eq!(
            ok[0],
            Item::Record(json!({"name": "a"}).as_object().unwrap().clone())
        );
        assert!(matches!(&ok[2], Item::Problem(p) if p.message == "access denied"));
    }

    #[test]
    fn a_record_of_another_list_is_refused() {
        let mut w = Writer::new(Vec::new(), &header(List::NamedPipe)).unwrap();
        assert!(w.add(&Hotfix::default()).is_err());
    }

    #[test]
    fn cut_off_anywhere_is_noticed() {
        let b = sample();
        for n in 0..b.len() - 1 {
            match Reader::new(&b[..n]) {
                Err(_) => {}
                Ok(mut r) => {
                    let mut bad = 0;
                    while let Some(i) = r.next_item() {
                        bad += i.is_err() as u32;
                    }
                    assert!(bad > 0, "cut at {n} of {} was not noticed", b.len());
                }
            }
        }
        // the last byte is only the end line's newline
        assert!(read(&b[..b.len() - 1]).1.is_empty());
    }

    #[test]
    fn damage_is_reported_and_reading_goes_on() {
        let text = String::from_utf8(sample()).unwrap();
        let broken = text.replace("{\"record\":\"named_pipe\",\"name\":\"a\"}", "{\"record\":");
        let (ok, bad) = read(broken.as_bytes());
        assert_eq!((ok.len(), bad.len()), (2, 1));
        assert!(bad[0].recoverable && bad[0].line == 2, "{bad:?}");
        // a missing line, extra data, a wrong type, another list, a later format
        let less = text.replace("{\"record\":\"named_pipe\",\"name\":\"a\"}\n", "");
        assert!(read(less.as_bytes()).1[0].message.contains("counts 2"));
        let more = format!("{text}{{}}\n");
        assert!(read(more.as_bytes()).1[0].message.contains("after the end"));
        let typed = text.replace("\"name\":\"a\"", "\"name\":7");
        assert_eq!(read(typed.as_bytes()).1.len(), 1);
        let other = text.replacen("\"record\":\"named_pipe\"", "\"record\":\"hotfix\"", 1);
        assert_eq!(read(other.as_bytes()).1.len(), 1);
        let later = text.replace("live/1", "live/2");
        assert!(Reader::new(later.as_bytes()).is_err());
        assert!(Reader::new(&b""[..]).is_err());
    }

    #[test]
    fn unknown_fields_are_kept() {
        let text = String::from_utf8(sample())
            .unwrap()
            .replace("\"name\":\"a\"", "\"name\":\"a\",\"new\":1");
        let (ok, bad) = read(text.as_bytes());
        assert!(bad.is_empty());
        assert!(matches!(&ok[0], Item::Record(m) if m["new"] == json!(1)));
    }

    #[test]
    fn a_line_over_the_limit_is_skipped() {
        let text = String::from_utf8(sample()).unwrap();
        let long = "x".repeat(MAX_LINE + 1);
        let text = text.replacen("\"name\":\"a\"", &format!("\"name\":\"{long}\""), 1);
        let (ok, bad) = read(text.as_bytes());
        assert_eq!((ok.len(), bad.len()), (2, 1));
        assert!(bad[0].message.contains("longer than"));
    }

    #[test]
    fn filetimes() {
        assert_eq!(
            filetime_utc(116_444_736_000_000_000).as_deref(),
            Some("1970-01-01T00:00:00.0000000Z")
        );
        assert_eq!(
            filetime_utc(133_170_048_000_000_001).as_deref(),
            Some("2023-01-01T00:00:00.0000001Z")
        );
        assert_eq!(filetime_utc(0), None);
        assert_eq!(filetime_utc(u64::MAX), None);
    }

    #[test]
    fn invalid_text_keeps_its_units() {
        let mut l = Lossy::new();
        assert_eq!(utf16_text(&[0x41, 0xd800], "name", &mut l), "A\u{fffd}");
        assert_eq!(l["name"], "0041d800");
        assert_eq!(utf8_text(&[0x41, 0xff], "path", &mut l), "A\u{fffd}");
        assert_eq!(l["path"], "41ff");
        assert_eq!(utf16_text(&[0x42], "x", &mut l), "B");
        assert_eq!(l.len(), 2);
    }

    /// docs/live-data-format.md has a section for every list with a table
    /// row for every field, taken from this file's own text.
    #[test]
    fn every_field_is_documented() {
        const DOC: &str = include_str!("../../../docs/live-data-format.md");
        const SRC: &str = include_str!("live.rs");
        for (list, record) in [
            ("process", "Process"),
            ("module", "Module"),
            ("socket", "Socket"),
            ("named_pipe", "NamedPipe"),
            ("service", "Service"),
            ("kernel_module", "KernelModule"),
            ("wmi_subscription", "WmiSubscription"),
            ("defender", "WmiObject"),
            ("software", "Software"),
            ("hotfix", "Hotfix"),
            ("shadow_copy", "ShadowCopy"),
            ("file", "FileFacts"),
            ("open_file", "OpenFile"),
            ("unix_socket", "UnixSocket"),
            ("packet_socket", "PacketSocket"),
            ("bpf_program", "BpfProgram"),
            ("container", "Container"),
        ] {
            assert!(List::from_name(list).is_some());
            let section = DOC
                .split("\n## ")
                .find(|s| s.lines().next() == Some(list))
                .unwrap_or_else(|| panic!("no section {list}"));
            let named: Vec<&str> = section
                .lines()
                .filter(|l| l.starts_with("| `"))
                .filter_map(|l| l.split('|').nth(1))
                .flat_map(|c| c.split('`').skip(1).step_by(2))
                .collect();
            let body = SRC
                .split_once(&format!("pub struct {record} {{"))
                .unwrap()
                .1
                .split("\n}")
                .next()
                .unwrap();
            let fields: Vec<&str> = body
                .lines()
                .filter_map(|l| l.trim().strip_prefix("pub ")?.split_once(':'))
                .map(|(f, _)| f)
                .filter(|f| !["unread", "lossy"].contains(f))
                .collect();
            assert!(!fields.is_empty());
            for f in &fields {
                assert!(named.contains(f), "{list}.{f} is not documented");
            }
            for n in named {
                assert!(fields.contains(&n), "{list}.{n} is not a field");
            }
        }
        assert_eq!(List::ALL.len(), 17);
    }
}
