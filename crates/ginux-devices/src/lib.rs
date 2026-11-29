#![no_std]

pub const MAX_DEVICE_NAME: usize = 16;
pub const MAX_FRAME_SIZE: usize = 2048;
pub const IOCTL_CONSOLE_GET_SIZE: u64 = 0x5413;
pub const IOCTL_BLOCK_GET_SIZE: u64 = 0x8008_1272;
/// Linux `RNDGETENTCNT`: the entropy count of the random devices.
pub const IOCTL_RANDOM_GET_ENTROPY_COUNT: u64 = 0x8004_5200;
/// Linux `RNDADDTOENTCNT`, `RNDADDENTROPY`, `RNDZAPENTCNT`, `RNDCLEARPOOL` and
/// `RNDRESEEDCRNG`: they change the host entropy pool and need `CAP_SYS_ADMIN`.
pub const IOCTL_RANDOM_PRIVILEGED: [u64; 5] = [0x4004_5201, 0x4008_5203, 0x5204, 0x5206, 0x5207];
/// The entropy count Linux reports once its random generator is ready. The
/// random devices only ever serve bytes from a ready generator.
pub const RANDOM_READY_ENTROPY_BITS: u32 = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceError {
    InvalidName,
    UnknownDevice,
    NotAssigned,
    AssignmentConflict,
    RegistryFull,
    DescriptorLimit,
    InvalidDescriptor,
    PermissionDenied,
    InvalidPayload,
    UnknownIoctl,
    DirectMappingDenied,
    OutOfRange,
    ReadOnly,
    Backend,
    Closed,
    FrameTooLarge,
    QueueFull,
    QueueEmpty,
    /// The device has ioctls, but not this request (Linux EINVAL). A device
    /// without any ioctl reports `UnknownIoctl` (Linux ENOTTY) instead.
    UnsupportedRequest,
    /// The entropy source is not ready and the read would have to wait.
    WouldBlock,
}

/// The source of bytes read from the random devices. It must be
/// cryptographically secure and must never block; a source that is not ready
/// reports `DeviceError::WouldBlock`.
pub trait EntropySource {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), DeviceError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceKind {
    Console,
    Null,
    Zero,
    /// Linux `/dev/random` (1:8). Like Linux since 5.18 it never blocks once
    /// the entropy source is ready, so it behaves exactly as `Urandom`.
    Random,
    /// Linux `/dev/urandom` (1:9).
    Urandom,
    Block,
    Network,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceName {
    bytes: [u8; MAX_DEVICE_NAME],
    len: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceView {
    pub name: DeviceName,
    pub kind: DeviceKind,
    pub major: u32,
    pub minor: u32,
}

impl DeviceName {
    pub fn new(value: &[u8]) -> Result<Self, DeviceError> {
        if value.is_empty()
            || value.len() > MAX_DEVICE_NAME
            || !value
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(DeviceError::InvalidName);
        }
        let mut name = Self {
            bytes: [0; MAX_DEVICE_NAME],
            len: value.len() as u8,
        };
        name.bytes[..value.len()].copy_from_slice(value);
        Ok(name)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

#[derive(Clone, Copy)]
struct Assignment {
    active: bool,
    instance: u64,
    backend: u64,
    name: DeviceName,
    kind: DeviceKind,
}

impl Assignment {
    const fn empty() -> Self {
        Self {
            active: false,
            instance: 0,
            backend: 0,
            name: DeviceName {
                bytes: [0; MAX_DEVICE_NAME],
                len: 0,
            },
            kind: DeviceKind::Null,
        }
    }
}

#[derive(Clone, Copy)]
struct Descriptor {
    open: bool,
    instance: u64,
    assignment: usize,
}

impl Descriptor {
    const fn empty() -> Self {
        Self {
            open: false,
            instance: 0,
            assignment: 0,
        }
    }
}

pub struct DeviceRegistry<const DEVICES: usize, const FDS: usize> {
    assignments: [Assignment; DEVICES],
    descriptors: [Descriptor; FDS],
}

impl<const DEVICES: usize, const FDS: usize> Default for DeviceRegistry<DEVICES, FDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const DEVICES: usize, const FDS: usize> DeviceRegistry<DEVICES, FDS> {
    pub const fn new() -> Self {
        Self {
            assignments: [Assignment::empty(); DEVICES],
            descriptors: [Descriptor::empty(); FDS],
        }
    }

    pub fn assign(
        &mut self,
        instance: u64,
        backend: u64,
        name: DeviceName,
        kind: DeviceKind,
    ) -> Result<(), DeviceError> {
        if self.assignments.iter().any(|entry| {
            entry.active
                && (entry.backend == backend
                    || (entry.instance == instance && entry.name.as_bytes() == name.as_bytes()))
        }) {
            return Err(DeviceError::AssignmentConflict);
        }
        let slot = self
            .assignments
            .iter_mut()
            .find(|entry| !entry.active)
            .ok_or(DeviceError::RegistryFull)?;
        *slot = Assignment {
            active: true,
            instance,
            backend,
            name,
            kind,
        };
        Ok(())
    }

    pub fn visible(&self, instance: u64, output: &mut [DeviceName]) -> usize {
        let mut count = 0;
        for entry in self
            .assignments
            .iter()
            .filter(|entry| entry.active && entry.instance == instance)
        {
            if count == output.len() {
                break;
            }
            output[count] = entry.name;
            count += 1;
        }
        count
    }

    pub fn views(&self, instance: u64, output: &mut [DeviceView]) -> usize {
        let mut count = 0usize;
        for (index, entry) in self
            .assignments
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.active && entry.instance == instance)
        {
            if count == output.len() {
                break;
            }
            let (major, minor) = match entry.kind {
                DeviceKind::Console => (5, 1),
                DeviceKind::Null => (1, 3),
                DeviceKind::Zero => (1, 5),
                DeviceKind::Random => (1, 8),
                DeviceKind::Urandom => (1, 9),
                DeviceKind::Block => (254, index as u32),
                DeviceKind::Network => (0, index as u32 + 1),
            };
            output[count] = DeviceView {
                name: entry.name,
                kind: entry.kind,
                major,
                minor,
            };
            count += 1;
        }
        count
    }

    /// The view of one device assigned to `instance` under `name`.
    pub fn view(&self, instance: u64, name: &[u8]) -> Option<DeviceView> {
        let mut views = [DeviceView {
            name: DeviceName {
                bytes: [0; MAX_DEVICE_NAME],
                len: 0,
            },
            kind: DeviceKind::Null,
            major: 0,
            minor: 0,
        }; DEVICES];
        let count = self.views(instance, &mut views);
        views[..count]
            .iter()
            .find(|view| view.name.as_bytes() == name)
            .copied()
    }

    /// The view of the device an open descriptor of `instance` refers to.
    pub fn descriptor_view(&self, instance: u64, fd: u32) -> Result<DeviceView, DeviceError> {
        let name = self.descriptor(instance, fd)?.name;
        self.view(instance, name.as_bytes())
            .ok_or(DeviceError::InvalidDescriptor)
    }

    pub fn open(&mut self, instance: u64, name: &[u8]) -> Result<u32, DeviceError> {
        let assignment = self
            .assignments
            .iter()
            .position(|entry| {
                entry.active && entry.instance == instance && entry.name.as_bytes() == name
            })
            .ok_or(DeviceError::NotAssigned)?;
        let descriptor = self
            .descriptors
            .iter_mut()
            .position(|entry| !entry.open)
            .ok_or(DeviceError::DescriptorLimit)?;
        self.descriptors[descriptor] = Descriptor {
            open: true,
            instance,
            assignment,
        };
        Ok(0x4000_0000 | descriptor as u32)
    }

    fn descriptor(&self, instance: u64, fd: u32) -> Result<&Assignment, DeviceError> {
        if fd & 0x4000_0000 == 0 {
            return Err(DeviceError::InvalidDescriptor);
        }
        let index = (fd & 0x3fff_ffff) as usize;
        let descriptor = self
            .descriptors
            .get(index)
            .filter(|entry| entry.open && entry.instance == instance)
            .ok_or(DeviceError::InvalidDescriptor)?;
        self.assignments
            .get(descriptor.assignment)
            .filter(|entry| entry.active && entry.instance == instance)
            .ok_or(DeviceError::InvalidDescriptor)
    }

    /// Fill `output` from the device. Only the random devices consult
    /// `entropy`; every other device ignores it.
    pub fn read<E: EntropySource>(
        &self,
        instance: u64,
        fd: u32,
        output: &mut [u8],
        entropy: &mut E,
    ) -> Result<usize, DeviceError> {
        let kind = self.descriptor(instance, fd)?.kind;
        match kind {
            DeviceKind::Null | DeviceKind::Console => Ok(0),
            DeviceKind::Zero => {
                output.fill(0);
                Ok(output.len())
            }
            DeviceKind::Random | DeviceKind::Urandom => {
                entropy.fill(output)?;
                Ok(output.len())
            }
            DeviceKind::Block | DeviceKind::Network => Err(DeviceError::PermissionDenied),
        }
    }

    /// Writes to null and console are consumed. Writes to the random devices
    /// are accepted and discarded, as Linux does for a caller that may not
    /// credit entropy: an instance never feeds the host entropy pool.
    pub fn write(&self, instance: u64, fd: u32, input: &[u8]) -> Result<usize, DeviceError> {
        match self.descriptor(instance, fd)?.kind {
            DeviceKind::Null | DeviceKind::Console | DeviceKind::Random | DeviceKind::Urandom => {
                Ok(input.len())
            }
            DeviceKind::Zero | DeviceKind::Block | DeviceKind::Network => {
                Err(DeviceError::PermissionDenied)
            }
        }
    }

    pub fn ioctl(
        &self,
        instance: u64,
        fd: u32,
        request: u64,
        payload: &mut [u8],
    ) -> Result<(), DeviceError> {
        let kind = self.descriptor(instance, fd)?.kind;
        match (kind, request) {
            (DeviceKind::Console, IOCTL_CONSOLE_GET_SIZE) if payload.len() == 8 => {
                payload.copy_from_slice(&[24, 0, 80, 0, 0, 0, 0, 0]);
                Ok(())
            }
            (DeviceKind::Console, IOCTL_CONSOLE_GET_SIZE) => Err(DeviceError::InvalidPayload),
            (DeviceKind::Random | DeviceKind::Urandom, IOCTL_RANDOM_GET_ENTROPY_COUNT)
                if payload.len() == 4 =>
            {
                payload.copy_from_slice(&RANDOM_READY_ENTROPY_BITS.to_ne_bytes());
                Ok(())
            }
            (DeviceKind::Random | DeviceKind::Urandom, IOCTL_RANDOM_GET_ENTROPY_COUNT) => {
                Err(DeviceError::InvalidPayload)
            }
            (DeviceKind::Random | DeviceKind::Urandom, request)
                if IOCTL_RANDOM_PRIVILEGED.contains(&request) =>
            {
                Err(DeviceError::PermissionDenied)
            }
            (DeviceKind::Random | DeviceKind::Urandom, _) => Err(DeviceError::UnsupportedRequest),
            _ => Err(DeviceError::UnknownIoctl),
        }
    }

    pub fn map(&self, instance: u64, fd: u32) -> Result<(), DeviceError> {
        self.descriptor(instance, fd)?;
        Err(DeviceError::DirectMappingDenied)
    }

    pub fn close(&mut self, instance: u64, fd: u32) -> Result<(), DeviceError> {
        self.descriptor(instance, fd)?;
        let index = (fd & 0x3fff_ffff) as usize;
        self.descriptors[index] = Descriptor::empty();
        Ok(())
    }

    pub fn revoke(&mut self, instance: u64) {
        for descriptor in &mut self.descriptors {
            if descriptor.open && descriptor.instance == instance {
                *descriptor = Descriptor::empty();
            }
        }
        for assignment in &mut self.assignments {
            if assignment.active && assignment.instance == instance {
                *assignment = Assignment::empty();
            }
        }
    }
}

pub trait BlockBackend {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<(), DeviceError>;
    fn write_at(&mut self, offset: u64, input: &[u8]) -> Result<(), DeviceError>;
    fn flush(&mut self) -> Result<(), DeviceError>;
    fn close(&mut self) -> Result<(), DeviceError>;
}

pub struct Partition<B> {
    backend: B,
    start: u64,
    len: u64,
    read_only: bool,
    closed: bool,
}

impl<B: BlockBackend> Partition<B> {
    pub fn new(backend: B, start: u64, len: u64, read_only: bool) -> Result<Self, DeviceError> {
        let end = start.checked_add(len).ok_or(DeviceError::OutOfRange)?;
        if len == 0 || end > backend.len() {
            return Err(DeviceError::OutOfRange);
        }
        Ok(Self {
            backend,
            start,
            len,
            read_only,
            closed: false,
        })
    }

    fn range(&self, offset: u64, size: usize) -> Result<u64, DeviceError> {
        if self.closed {
            return Err(DeviceError::Closed);
        }
        let end = offset
            .checked_add(size as u64)
            .ok_or(DeviceError::OutOfRange)?;
        if end > self.len {
            return Err(DeviceError::OutOfRange);
        }
        self.start
            .checked_add(offset)
            .ok_or(DeviceError::OutOfRange)
    }

    pub fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<(), DeviceError> {
        let absolute = self.range(offset, output.len())?;
        self.backend.read_at(absolute, output)
    }

    pub fn write_at(&mut self, offset: u64, input: &[u8]) -> Result<(), DeviceError> {
        if self.read_only {
            return Err(DeviceError::ReadOnly);
        }
        let absolute = self.range(offset, input.len())?;
        self.backend.write_at(absolute, input)
    }

    pub fn size(&self) -> u64 {
        self.len
    }

    pub fn flush(&mut self) -> Result<(), DeviceError> {
        if self.closed {
            return Err(DeviceError::Closed);
        }
        self.backend.flush()
    }

    pub fn close(&mut self) -> Result<(), DeviceError> {
        if self.closed {
            return Err(DeviceError::Closed);
        }
        self.backend.flush()?;
        self.backend.close()?;
        self.closed = true;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Frame {
    len: usize,
    bytes: [u8; MAX_FRAME_SIZE],
}

impl Frame {
    const fn empty() -> Self {
        Self {
            len: 0,
            bytes: [0; MAX_FRAME_SIZE],
        }
    }
}

pub struct IsolatedNetwork<const FRAMES: usize> {
    queue: [Frame; FRAMES],
    head: usize,
    len: usize,
    closed: bool,
}

impl<const FRAMES: usize> Default for IsolatedNetwork<FRAMES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const FRAMES: usize> IsolatedNetwork<FRAMES> {
    pub const fn new() -> Self {
        Self {
            queue: [Frame::empty(); FRAMES],
            head: 0,
            len: 0,
            closed: false,
        }
    }

    pub fn send(&mut self, frame: &[u8]) -> Result<(), DeviceError> {
        if self.closed {
            return Err(DeviceError::Closed);
        }
        if frame.is_empty() || frame.len() > MAX_FRAME_SIZE {
            return Err(DeviceError::FrameTooLarge);
        }
        if self.len == FRAMES {
            return Err(DeviceError::QueueFull);
        }
        let index = (self.head + self.len) % FRAMES;
        self.queue[index].bytes[..frame.len()].copy_from_slice(frame);
        self.queue[index].len = frame.len();
        self.len += 1;
        Ok(())
    }

    pub fn receive(&mut self, output: &mut [u8]) -> Result<usize, DeviceError> {
        if self.closed {
            return Err(DeviceError::Closed);
        }
        if self.len == 0 {
            return Err(DeviceError::QueueEmpty);
        }
        let frame = &self.queue[self.head];
        if output.len() < frame.len {
            return Err(DeviceError::InvalidPayload);
        }
        output[..frame.len].copy_from_slice(&frame.bytes[..frame.len]);
        let size = frame.len;
        self.queue[self.head] = Frame::empty();
        self.head = (self.head + 1) % FRAMES;
        self.len -= 1;
        Ok(size)
    }

    pub fn control(&self, _request: u64) -> Result<(), DeviceError> {
        Err(DeviceError::UnknownIoctl)
    }

    pub fn close(&mut self) {
        self.queue.fill(Frame::empty());
        self.head = 0;
        self.len = 0;
        self.closed = true;
    }
}

/// A numeric TCP destination granted before a instance starts. Hostname resolution
/// belongs to the caller; connecting never expands this set or performs DNS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpEndpoint {
    pub family: TcpFamily,
    pub address: [u8; 16],
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpFamily {
    Ipv4,
    Ipv6,
}

impl TcpEndpoint {
    pub fn ipv4(address: [u8; 4], port: u16) -> Result<Self, NetworkError> {
        let mut bytes = [0; 16];
        bytes[..4].copy_from_slice(&address);
        let endpoint = Self {
            family: TcpFamily::Ipv4,
            address: bytes,
            port,
        };
        endpoint.validate()?;
        Ok(endpoint)
    }

    pub fn ipv6(address: [u8; 16], port: u16) -> Result<Self, NetworkError> {
        let endpoint = Self {
            family: TcpFamily::Ipv6,
            address,
            port,
        };
        endpoint.validate()?;
        Ok(endpoint)
    }

    fn validate(&self) -> Result<(), NetworkError> {
        if self.port == 0
            || (self.family == TcpFamily::Ipv4 && self.address[4..].iter().any(|byte| *byte != 0))
        {
            return Err(NetworkError::InvalidEndpoint);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkError {
    InvalidEndpoint,
    PermissionDenied,
    DescriptorLimit,
    InvalidDescriptor,
    AlreadyConnected,
    NotConnected,
    WouldBlock,
    ByteLimit,
    Closed,
    /// The backend preserves an operating-system error without granting access
    /// to any underlying descriptor or address not present in the policy.
    Backend(i32),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TcpReadiness {
    pub readable: bool,
    pub writable: bool,
    pub hangup: bool,
    pub error: bool,
}

/// Nonblocking TCP supplied by the supervisor. A successful connect may still
/// be in progress; readiness and socket_error report its eventual outcome.
/// Every handle stays private to this owner. close must release it exactly once,
/// including when the connection is still in progress or already shut down.
pub trait TcpBackend {
    type Handle: Copy;
    fn connect(&mut self, endpoint: TcpEndpoint) -> Result<Self::Handle, NetworkError>;
    fn read(&mut self, handle: Self::Handle, output: &mut [u8]) -> Result<usize, NetworkError>;
    fn write(&mut self, handle: Self::Handle, input: &[u8]) -> Result<usize, NetworkError>;
    fn readiness(&mut self, handle: Self::Handle) -> Result<TcpReadiness, NetworkError>;
    /// Optional peer write-half closure, separate from a full socket hangup.
    /// Backends without this observation retain their existing readiness API.
    fn read_half_closed(&mut self, _handle: Self::Handle) -> Result<bool, NetworkError> {
        Err(NetworkError::Backend(95))
    }
    fn socket_error(&mut self, handle: Self::Handle) -> Result<i32, NetworkError>;
    fn endpoint(&mut self, handle: Self::Handle, peer: bool) -> Result<TcpEndpoint, NetworkError>;
    fn set_nodelay(&mut self, handle: Self::Handle, enabled: bool) -> Result<(), NetworkError>;
    fn shutdown(
        &mut self,
        handle: Self::Handle,
        read: bool,
        write: bool,
    ) -> Result<(), NetworkError>;
    fn close(&mut self, handle: Self::Handle);
}

#[derive(Clone, Copy)]
struct TcpSocket<H: Copy> {
    family: TcpFamily,
    handle: Option<H>,
}

/// Supervisor-owned TCP sockets with an immutable endpoint set, bounded slots,
/// and one cumulative sent/received byte budget. Public descriptor aliases are
/// counted by the caller and share a slot until their final close.
pub struct BoundedTcp<B: TcpBackend, const ENDPOINTS: usize, const SOCKETS: usize> {
    backend: B,
    endpoints: [Option<TcpEndpoint>; ENDPOINTS],
    sockets: [Option<TcpSocket<B::Handle>>; SOCKETS],
    socket_limit: usize,
    remaining_bytes: u64,
    revoked: bool,
}

impl<B: TcpBackend, const ENDPOINTS: usize, const SOCKETS: usize>
    BoundedTcp<B, ENDPOINTS, SOCKETS>
{
    pub fn new(
        backend: B,
        endpoints: &[TcpEndpoint],
        socket_limit: usize,
        byte_limit: u64,
    ) -> Result<Self, NetworkError> {
        if endpoints.is_empty()
            || endpoints.len() > ENDPOINTS
            || socket_limit == 0
            || socket_limit > SOCKETS
            || byte_limit == 0
        {
            return Err(NetworkError::InvalidEndpoint);
        }
        let mut allowed = [None; ENDPOINTS];
        for (index, endpoint) in endpoints.iter().copied().enumerate() {
            endpoint.validate()?;
            if endpoints[..index].contains(&endpoint) {
                return Err(NetworkError::InvalidEndpoint);
            }
            allowed[index] = Some(endpoint);
        }
        Ok(Self {
            backend,
            endpoints: allowed,
            sockets: [None; SOCKETS],
            socket_limit,
            remaining_bytes: byte_limit,
            revoked: false,
        })
    }

    pub fn open(&mut self, family: TcpFamily) -> Result<u32, NetworkError> {
        if self.revoked {
            return Err(NetworkError::Closed);
        }
        let index = self.sockets[..self.socket_limit]
            .iter()
            .position(Option::is_none)
            .ok_or(NetworkError::DescriptorLimit)?;
        let socket = u32::try_from(index).map_err(|_| NetworkError::DescriptorLimit)?;
        self.sockets[index] = Some(TcpSocket {
            family,
            handle: None,
        });
        Ok(socket)
    }

    pub fn connect(&mut self, socket: u32, endpoint: TcpEndpoint) -> Result<(), NetworkError> {
        let current = *self.socket(socket)?;
        if current.handle.is_some() {
            return Err(NetworkError::AlreadyConnected);
        }
        if current.family != endpoint.family {
            return Err(NetworkError::InvalidEndpoint);
        }
        endpoint.validate()?;
        if !self.endpoints.contains(&Some(endpoint)) {
            return Err(NetworkError::PermissionDenied);
        }
        let handle = self.backend.connect(endpoint)?;
        self.sockets[socket as usize].as_mut().unwrap().handle = Some(handle);
        Ok(())
    }

    pub fn read(&mut self, socket: u32, output: &mut [u8]) -> Result<usize, NetworkError> {
        let handle = self.handle(socket)?;
        if output.is_empty() {
            return Ok(0);
        }
        let length = self.transfer_length(output.len())?;
        let count = self.backend.read(handle, &mut output[..length])?;
        if count > length {
            return Err(NetworkError::Backend(5));
        }
        self.remaining_bytes -= count as u64;
        Ok(count)
    }

    pub fn write(&mut self, socket: u32, input: &[u8]) -> Result<usize, NetworkError> {
        let handle = self.handle(socket)?;
        if input.is_empty() {
            return Ok(0);
        }
        let length = self.transfer_length(input.len())?;
        let count = self.backend.write(handle, &input[..length])?;
        if count > length {
            return Err(NetworkError::Backend(5));
        }
        self.remaining_bytes -= count as u64;
        Ok(count)
    }

    pub fn readiness(&mut self, socket: u32) -> Result<TcpReadiness, NetworkError> {
        let handle = self.handle(socket)?;
        self.backend.readiness(handle)
    }

    pub fn read_half_closed(&mut self, socket: u32) -> Result<bool, NetworkError> {
        let handle = self.handle(socket)?;
        self.backend.read_half_closed(handle)
    }

    pub fn socket_error(&mut self, socket: u32) -> Result<i32, NetworkError> {
        let handle = self.handle(socket)?;
        self.backend.socket_error(handle)
    }

    pub fn endpoint(&mut self, socket: u32, peer: bool) -> Result<TcpEndpoint, NetworkError> {
        let handle = self.handle(socket)?;
        self.backend.endpoint(handle, peer)
    }

    pub fn set_nodelay(&mut self, socket: u32, enabled: bool) -> Result<(), NetworkError> {
        let handle = self.handle(socket)?;
        self.backend.set_nodelay(handle, enabled)
    }

    pub fn shutdown(&mut self, socket: u32, read: bool, write: bool) -> Result<(), NetworkError> {
        let handle = self.handle(socket)?;
        if !read && !write {
            return Err(NetworkError::Backend(22));
        }
        self.backend.shutdown(handle, read, write)
    }

    pub fn close(&mut self, socket: u32) -> Result<(), NetworkError> {
        self.socket(socket)?;
        if let Some(handle) = self.sockets[socket as usize].take().unwrap().handle {
            self.backend.close(handle);
        }
        Ok(())
    }

    pub fn revoke(&mut self) {
        self.revoked = true;
        for socket in &mut self.sockets {
            if let Some(handle) = socket.take().and_then(|socket| socket.handle) {
                self.backend.close(handle);
            }
        }
    }

    pub fn remaining_bytes(&self) -> u64 {
        self.remaining_bytes
    }

    fn socket(&self, socket: u32) -> Result<&TcpSocket<B::Handle>, NetworkError> {
        if self.revoked {
            return Err(NetworkError::Closed);
        }
        self.sockets
            .get(socket as usize)
            .and_then(Option::as_ref)
            .ok_or(NetworkError::InvalidDescriptor)
    }

    fn handle(&self, socket: u32) -> Result<B::Handle, NetworkError> {
        self.socket(socket)?
            .handle
            .ok_or(NetworkError::NotConnected)
    }

    fn transfer_length(&self, requested: usize) -> Result<usize, NetworkError> {
        if self.remaining_bytes == 0 {
            return Err(NetworkError::ByteLimit);
        }
        Ok(requested
            .min(4096)
            .min(self.remaining_bytes.min(usize::MAX as u64) as usize))
    }
}

impl<B: TcpBackend, const ENDPOINTS: usize, const SOCKETS: usize> Drop
    for BoundedTcp<B, ENDPOINTS, SOCKETS>
{
    fn drop(&mut self) {
        self.revoke();
    }
}

/// Linux supervisor adapter. Sockets are always nonblocking and close-on-exec;
/// they are never installed in a workload's native descriptor table.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub struct LinuxTcpBackend;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub struct LinuxTcpHandle(i32);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl LinuxTcpBackend {
    unsafe fn call(number: usize, args: [usize; 6]) -> i64 {
        let result: i64;
        core::arch::asm!("syscall", inlateout("rax") number as i64 => result,
            in("rdi") args[0], in("rsi") args[1], in("rdx") args[2],
            in("r10") args[3], in("r8") args[4], in("r9") args[5],
            lateout("rcx") _, lateout("r11") _, options(nostack));
        result
    }

    fn result(result: i64) -> Result<usize, NetworkError> {
        match result {
            -11 => Err(NetworkError::WouldBlock),
            value if value < 0 => Err(NetworkError::Backend((-value) as i32)),
            value => Ok(value as usize),
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl TcpBackend for LinuxTcpBackend {
    type Handle = LinuxTcpHandle;

    fn connect(&mut self, endpoint: TcpEndpoint) -> Result<Self::Handle, NetworkError> {
        endpoint.validate()?;
        let family = match endpoint.family {
            TcpFamily::Ipv4 => 2u16,
            TcpFamily::Ipv6 => 10u16,
        };
        let fd = Self::result(unsafe {
            Self::call(41, [family as usize, 1 | 0x800 | 0x80000, 6, 0, 0, 0])
        })?;
        let mut address = [0u8; 28];
        address[..2].copy_from_slice(&family.to_ne_bytes());
        address[2..4].copy_from_slice(&endpoint.port.to_be_bytes());
        let size = if endpoint.family == TcpFamily::Ipv4 {
            address[4..8].copy_from_slice(&endpoint.address[..4]);
            16
        } else {
            address[8..24].copy_from_slice(&endpoint.address);
            28
        };
        let result = unsafe { Self::call(42, [fd, address.as_ptr() as usize, size, 0, 0, 0]) };
        if result < 0 && result != -115 {
            // EINPROGRESS remains owned until poll/close.
            unsafe {
                Self::call(3, [fd, 0, 0, 0, 0, 0]);
            }
            return Err(NetworkError::Backend((-result) as i32));
        }
        Ok(LinuxTcpHandle(fd as i32))
    }

    fn read(&mut self, handle: Self::Handle, output: &mut [u8]) -> Result<usize, NetworkError> {
        Self::result(unsafe {
            Self::call(
                45,
                [
                    handle.0 as usize,
                    output.as_mut_ptr() as usize,
                    output.len(),
                    0x40,
                    0,
                    0,
                ],
            )
        })
    }

    fn write(&mut self, handle: Self::Handle, input: &[u8]) -> Result<usize, NetworkError> {
        // MSG_NOSIGNAL prevents a closed peer from terminating the supervisor.
        Self::result(unsafe {
            Self::call(
                44,
                [
                    handle.0 as usize,
                    input.as_ptr() as usize,
                    input.len(),
                    0x4040,
                    0,
                    0,
                ],
            )
        })
    }

    fn readiness(&mut self, handle: Self::Handle) -> Result<TcpReadiness, NetworkError> {
        #[repr(C)]
        struct PollFd {
            fd: i32,
            events: i16,
            revents: i16,
        }
        let mut fd = PollFd {
            fd: handle.0,
            events: 5,
            revents: 0,
        };
        Self::result(unsafe { Self::call(7, [&mut fd as *mut PollFd as usize, 1, 0, 0, 0, 0]) })?;
        if fd.revents & 0x20 != 0 {
            return Err(NetworkError::InvalidDescriptor);
        }
        Ok(TcpReadiness {
            readable: fd.revents & 1 != 0,
            writable: fd.revents & 4 != 0,
            hangup: fd.revents & 0x10 != 0,
            error: fd.revents & 8 != 0,
        })
    }

    fn read_half_closed(&mut self, handle: Self::Handle) -> Result<bool, NetworkError> {
        #[repr(C)]
        struct PollFd {
            fd: i32,
            events: i16,
            revents: i16,
        }
        let mut fd = PollFd {
            fd: handle.0,
            events: 0x2000,
            revents: 0,
        };
        Self::result(unsafe { Self::call(7, [&mut fd as *mut PollFd as usize, 1, 0, 0, 0, 0]) })?;
        if fd.revents & 0x20 != 0 {
            return Err(NetworkError::InvalidDescriptor);
        }
        Ok(fd.revents & 0x2000 != 0)
    }

    fn socket_error(&mut self, handle: Self::Handle) -> Result<i32, NetworkError> {
        let mut error = 0i32;
        let mut size = 4u32;
        Self::result(unsafe {
            Self::call(
                55,
                [
                    handle.0 as usize,
                    1,
                    4,
                    &mut error as *mut i32 as usize,
                    &mut size as *mut u32 as usize,
                    0,
                ],
            )
        })?;
        if size != 4 {
            return Err(NetworkError::Backend(5));
        }
        Ok(error)
    }

    fn endpoint(&mut self, handle: Self::Handle, peer: bool) -> Result<TcpEndpoint, NetworkError> {
        let mut address = [0u8; 28];
        let mut size = address.len() as u32;
        Self::result(unsafe {
            Self::call(
                if peer { 52 } else { 51 },
                [
                    handle.0 as usize,
                    address.as_mut_ptr() as usize,
                    &mut size as *mut u32 as usize,
                    0,
                    0,
                    0,
                ],
            )
        })?;
        let port = u16::from_be_bytes([address[2], address[3]]);
        match (u16::from_ne_bytes([address[0], address[1]]), size) {
            (2, 16) => TcpEndpoint::ipv4([address[4], address[5], address[6], address[7]], port),
            (10, 28) => {
                let mut ip = [0; 16];
                ip.copy_from_slice(&address[8..24]);
                TcpEndpoint::ipv6(ip, port)
            }
            _ => Err(NetworkError::Backend(5)),
        }
    }

    fn set_nodelay(&mut self, handle: Self::Handle, enabled: bool) -> Result<(), NetworkError> {
        let value = i32::from(enabled);
        Self::result(unsafe {
            Self::call(
                54,
                [handle.0 as usize, 6, 1, &value as *const i32 as usize, 4, 0],
            )
        })
        .map(|_| ())
    }

    fn shutdown(
        &mut self,
        handle: Self::Handle,
        read: bool,
        write: bool,
    ) -> Result<(), NetworkError> {
        let how = match (read, write) {
            (true, true) => 2,
            (false, true) => 1,
            (true, false) => 0,
            _ => return Err(NetworkError::Backend(22)),
        };
        Self::result(unsafe { Self::call(48, [handle.0 as usize, how, 0, 0, 0, 0]) }).map(|_| ())
    }

    fn close(&mut self, handle: Self::Handle) {
        // Linux releases the descriptor even if close reports EINTR; retrying
        // would risk closing a newly reused descriptor.
        unsafe {
            Self::call(3, [handle.0 as usize, 0, 0, 0, 0, 0]);
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec;
    use std::vec::Vec;

    /// A recognisable, counting entropy source for registry tests.
    struct Counting {
        calls: usize,
        ready: bool,
    }

    impl EntropySource for Counting {
        fn fill(&mut self, output: &mut [u8]) -> Result<(), DeviceError> {
            if !self.ready {
                return Err(DeviceError::WouldBlock);
            }
            self.calls += 1;
            for (index, byte) in output.iter_mut().enumerate() {
                *byte = (index as u8).wrapping_add(self.calls as u8) | 0x80;
            }
            Ok(())
        }
    }

    fn entropy() -> Counting {
        Counting {
            calls: 0,
            ready: true,
        }
    }

    struct MemoryBlock {
        bytes: Vec<u8>,
        flushes: usize,
        closed: bool,
    }

    impl BlockBackend for MemoryBlock {
        fn len(&self) -> u64 {
            self.bytes.len() as u64
        }
        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<(), DeviceError> {
            let start = offset as usize;
            let end = start
                .checked_add(output.len())
                .ok_or(DeviceError::OutOfRange)?;
            let source = self.bytes.get(start..end).ok_or(DeviceError::OutOfRange)?;
            output.copy_from_slice(source);
            Ok(())
        }
        fn write_at(&mut self, offset: u64, input: &[u8]) -> Result<(), DeviceError> {
            let start = offset as usize;
            let end = start
                .checked_add(input.len())
                .ok_or(DeviceError::OutOfRange)?;
            let destination = self
                .bytes
                .get_mut(start..end)
                .ok_or(DeviceError::OutOfRange)?;
            destination.copy_from_slice(input);
            Ok(())
        }
        fn flush(&mut self) -> Result<(), DeviceError> {
            self.flushes += 1;
            Ok(())
        }
        fn close(&mut self) -> Result<(), DeviceError> {
            self.closed = true;
            Ok(())
        }
    }

    fn block() -> MemoryBlock {
        MemoryBlock {
            bytes: vec![0; 64],
            flushes: 0,
            closed: false,
        }
    }

    #[test]
    fn revoke_only_tears_down_its_own_instance() {
        let mut registry: DeviceRegistry<8, 8> = DeviceRegistry::new();
        registry
            .assign(1, 10, DeviceName::new(b"null").unwrap(), DeviceKind::Null)
            .unwrap();
        registry
            .assign(2, 11, DeviceName::new(b"zero").unwrap(), DeviceKind::Zero)
            .unwrap();
        let one = registry.open(1, b"null").unwrap();
        let two = registry.open(2, b"zero").unwrap();
        registry.revoke(1);
        assert_eq!(
            registry.write(1, one, b"x"),
            Err(DeviceError::InvalidDescriptor)
        );
        assert_eq!(
            registry.write(2, two, b"keep"),
            Err(DeviceError::PermissionDenied)
        );
        assert!(registry.open(2, b"zero").is_ok());
    }

    #[test]
    fn registry_projects_only_assigned_devices_and_uses_virtual_handles() {
        let mut registry: DeviceRegistry<8, 8> = DeviceRegistry::new();
        registry
            .assign(1, 10, DeviceName::new(b"null").unwrap(), DeviceKind::Null)
            .unwrap();
        registry
            .assign(2, 11, DeviceName::new(b"zero").unwrap(), DeviceKind::Zero)
            .unwrap();
        let mut visible = [DeviceName::new(b"unused").unwrap(); 4];
        assert_eq!(registry.visible(1, &mut visible), 1);
        assert_eq!(visible[0].as_bytes(), b"null");
        assert_eq!(registry.open(1, b"zero"), Err(DeviceError::NotAssigned));
        let fd = registry.open(1, b"null").unwrap();
        assert_eq!(fd, 0x4000_0000);
        assert_eq!(registry.write(1, fd, b"discard"), Ok(7));
        assert_eq!(
            registry.write(2, fd, b"escape"),
            Err(DeviceError::InvalidDescriptor)
        );
    }

    #[test]
    fn pseudo_devices_and_console_are_ginux_owned() {
        let mut registry: DeviceRegistry<8, 8> = DeviceRegistry::new();
        for (backend, name, kind) in [
            (1, b"console".as_slice(), DeviceKind::Console),
            (2, b"null", DeviceKind::Null),
            (3, b"zero", DeviceKind::Zero),
            (4, b"random", DeviceKind::Random),
        ] {
            registry
                .assign(7, backend, DeviceName::new(name).unwrap(), kind)
                .unwrap();
        }
        let zero = registry.open(7, b"zero").unwrap();
        let mut bytes = [9; 8];
        let mut source = entropy();
        assert_eq!(registry.read(7, zero, &mut bytes, &mut source), Ok(8));
        assert_eq!(bytes, [0; 8]);
        let random = registry.open(7, b"random").unwrap();
        registry.read(7, random, &mut bytes, &mut source).unwrap();
        assert_ne!(bytes, [0; 8]);
        assert_eq!(source.calls, 1);
        let console = registry.open(7, b"console").unwrap();
        let mut size = [0; 8];
        registry
            .ioctl(7, console, IOCTL_CONSOLE_GET_SIZE, &mut size)
            .unwrap();
        assert_eq!(&size[..4], &[24, 0, 80, 0]);
    }

    #[test]
    fn random_devices_draw_only_from_the_entropy_source() {
        let mut registry: DeviceRegistry<4, 4> = DeviceRegistry::new();
        for (backend, name, kind) in [
            (1, b"null".as_slice(), DeviceKind::Null),
            (2, b"random", DeviceKind::Random),
            (3, b"urandom", DeviceKind::Urandom),
        ] {
            registry
                .assign(1, backend, DeviceName::new(name).unwrap(), kind)
                .unwrap();
        }
        let mut source = entropy();
        let null = registry.open(1, b"null").unwrap();
        let mut bytes = [0u8; 16];
        assert_eq!(registry.read(1, null, &mut bytes, &mut source), Ok(0));
        assert_eq!(source.calls, 0, "null never consumes entropy");
        for name in [b"random".as_slice(), b"urandom"] {
            let fd = registry.open(1, name).unwrap();
            bytes = [0; 16];
            assert_eq!(registry.read(1, fd, &mut bytes, &mut source), Ok(16));
            assert!(bytes.iter().all(|byte| *byte & 0x80 != 0));
            assert_eq!(registry.write(1, fd, b"never credited"), Ok(14));
            assert_eq!(registry.read(1, fd, &mut [], &mut source), Ok(0));
        }
        assert_eq!(source.calls, 4);
        let fd = registry.open(1, b"urandom").unwrap();
        let mut unready = Counting {
            calls: 0,
            ready: false,
        };
        assert_eq!(
            registry.read(1, fd, &mut bytes, &mut unready),
            Err(DeviceError::WouldBlock)
        );
        assert_eq!(
            registry.read(2, fd, &mut bytes, &mut source),
            Err(DeviceError::InvalidDescriptor)
        );
    }

    #[test]
    fn random_device_identity_and_ioctls_match_an_unprivileged_linux_caller() {
        let mut registry: DeviceRegistry<3, 8> = DeviceRegistry::new();
        for (backend, name, kind) in [
            (1, b"null".as_slice(), DeviceKind::Null),
            (2, b"random", DeviceKind::Random),
            (3, b"urandom", DeviceKind::Urandom),
        ] {
            registry
                .assign(1, backend, DeviceName::new(name).unwrap(), kind)
                .unwrap();
        }
        for (name, minor) in [(b"null".as_slice(), 3), (b"random", 8), (b"urandom", 9)] {
            let view = registry.view(1, name).unwrap();
            assert_eq!((view.major, view.minor), (1, minor));
            let fd = registry.open(1, name).unwrap();
            assert_eq!(registry.descriptor_view(1, fd), Ok(view));
        }
        assert_eq!(registry.view(1, b"zero"), None);
        assert_eq!(registry.view(2, b"random"), None);
        let null = registry.open(1, b"null").unwrap();
        assert_eq!(
            registry.ioctl(1, null, IOCTL_RANDOM_GET_ENTROPY_COUNT, &mut [0; 4]),
            Err(DeviceError::UnknownIoctl)
        );
        let random = registry.open(1, b"urandom").unwrap();
        let mut count = [0u8; 4];
        registry
            .ioctl(1, random, IOCTL_RANDOM_GET_ENTROPY_COUNT, &mut count)
            .unwrap();
        assert_eq!(u32::from_ne_bytes(count), RANDOM_READY_ENTROPY_BITS);
        for request in IOCTL_RANDOM_PRIVILEGED {
            assert_eq!(
                registry.ioctl(1, random, request, &mut []),
                Err(DeviceError::PermissionDenied)
            );
        }
        assert_eq!(
            registry.ioctl(1, random, 0x5401, &mut []),
            Err(DeviceError::UnsupportedRequest)
        );
        assert_eq!(
            registry.map(1, random),
            Err(DeviceError::DirectMappingDenied)
        );
    }

    #[test]
    fn conflicts_ioctls_mappings_and_revoke_fail_closed() {
        let mut registry: DeviceRegistry<4, 4> = DeviceRegistry::new();
        registry
            .assign(
                1,
                77,
                DeviceName::new(b"console").unwrap(),
                DeviceKind::Console,
            )
            .unwrap();
        assert_eq!(
            registry.assign(
                2,
                77,
                DeviceName::new(b"tty0").unwrap(),
                DeviceKind::Console
            ),
            Err(DeviceError::AssignmentConflict)
        );
        let fd = registry.open(1, b"console").unwrap();
        assert_eq!(
            registry.ioctl(1, fd, IOCTL_CONSOLE_GET_SIZE, &mut [0; 7]),
            Err(DeviceError::InvalidPayload)
        );
        assert_eq!(
            registry.ioctl(1, fd, 0xdead, &mut []),
            Err(DeviceError::UnknownIoctl)
        );
        assert_eq!(registry.map(1, fd), Err(DeviceError::DirectMappingDenied));
        registry.revoke(1);
        assert_eq!(
            registry.write(1, fd, b"x"),
            Err(DeviceError::InvalidDescriptor)
        );
        registry
            .assign(
                2,
                77,
                DeviceName::new(b"tty0").unwrap(),
                DeviceKind::Console,
            )
            .unwrap();
    }

    #[test]
    fn partition_offsets_map_to_absolute_backend_positions() {
        let mut partition = Partition::new(block(), 16, 16, false).unwrap();
        partition.write_at(2, b"abc").unwrap();
        assert_eq!(&partition.backend.bytes[18..21], b"abc");
        assert_eq!(&partition.backend.bytes[0..3], &[0, 0, 0]);
        assert_eq!(&partition.backend.bytes[16..18], &[0, 0]);
        let mut out = [0u8; 3];
        partition.read_at(2, &mut out).unwrap();
        assert_eq!(&out, b"abc");
    }

    #[test]
    fn block_partition_confines_reads_and_writes() {
        let mut partition = Partition::new(block(), 16, 16, false).unwrap();
        partition.write_at(0, b"inside").unwrap();
        let mut value = [0; 6];
        partition.read_at(0, &mut value).unwrap();
        assert_eq!(&value, b"inside");
        assert_eq!(partition.write_at(15, b"xx"), Err(DeviceError::OutOfRange));
        assert_eq!(
            partition.read_at(16, &mut [0; 1]),
            Err(DeviceError::OutOfRange)
        );
    }

    #[test]
    fn block_read_only_flush_and_close_policy() {
        let mut read_only = Partition::new(block(), 0, 32, true).unwrap();
        assert_eq!(read_only.write_at(0, b"x"), Err(DeviceError::ReadOnly));
        read_only.flush().unwrap();
        read_only.close().unwrap();
        assert_eq!(read_only.read_at(0, &mut [0; 1]), Err(DeviceError::Closed));
        assert_eq!(read_only.close(), Err(DeviceError::Closed));
    }

    #[test]
    fn network_is_isolated_bounded_and_revocable() {
        let mut network: IsolatedNetwork<2> = IsolatedNetwork::new();
        network.send(b"packet-one").unwrap();
        network.send(b"packet-two").unwrap();
        assert_eq!(network.send(b"packet-three"), Err(DeviceError::QueueFull));
        let mut output = [0; 32];
        let size = network.receive(&mut output).unwrap();
        assert_eq!(&output[..size], b"packet-one");
        assert_eq!(network.control(1), Err(DeviceError::UnknownIoctl));
        network.close();
        assert_eq!(network.send(b"after-close"), Err(DeviceError::Closed));
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn tcp_endpoint_slots_budget_and_revocation_use_real_connections() {
        use std::io::{Read, Write};
        use std::net::{Ipv4Addr, TcpListener};
        use std::time::{Duration, Instant};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let denied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        denied.set_nonblocking(true).unwrap();
        let endpoint =
            TcpEndpoint::ipv4([127, 0, 0, 1], listener.local_addr().unwrap().port()).unwrap();
        let forbidden =
            TcpEndpoint::ipv4([127, 0, 0, 1], denied.local_addr().unwrap().port()).unwrap();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut input = [0; 4];
            stream.read_exact(&mut input).unwrap();
            assert_eq!(&input, b"ping");
            stream.write_all(b"pong").unwrap();
            let mut byte = [0];
            match stream.read(&mut byte) {
                Ok(0) => {}
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                other => panic!("revocation left peer open: {other:?}"),
            }
        });
        let mut network: BoundedTcp<_, 2, 2> =
            BoundedTcp::new(LinuxTcpBackend, &[endpoint], 2, 7).unwrap();
        let socket = network.open(TcpFamily::Ipv4).unwrap();
        let unused = network.open(TcpFamily::Ipv4).unwrap();
        assert_eq!(
            network.open(TcpFamily::Ipv4),
            Err(NetworkError::DescriptorLimit)
        );
        assert_eq!(
            network.connect(socket, forbidden),
            Err(NetworkError::PermissionDenied)
        );
        assert!(
            matches!(denied.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
        assert_eq!(
            network.read(socket, &mut [0]),
            Err(NetworkError::NotConnected)
        );
        network.connect(socket, endpoint).unwrap();
        assert_eq!(
            network.connect(socket, endpoint),
            Err(NetworkError::AlreadyConnected)
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        while !network.readiness(socket).unwrap().writable {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(network.socket_error(socket), Ok(0));
        assert_eq!(network.endpoint(socket, true), Ok(endpoint));
        let local = network.endpoint(socket, false).unwrap();
        assert_eq!(local.family, TcpFamily::Ipv4);
        assert_eq!(&local.address[..4], &[127, 0, 0, 1]);
        assert_ne!(local.port, 0);
        network.set_nodelay(socket, true).unwrap();
        assert_eq!(network.write(socket, b"ping"), Ok(4));
        let mut response = [0; 16];
        let count = loop {
            match network.read(socket, &mut response) {
                Err(NetworkError::WouldBlock) => {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(1));
                }
                result => break result.unwrap(),
            }
        };
        assert_eq!(count, 3);
        assert_eq!(&response[..count], b"pon");
        assert_eq!(network.remaining_bytes(), 0);
        assert_eq!(network.write(socket, b"x"), Err(NetworkError::ByteLimit));
        assert_eq!(
            network.read(socket, &mut response),
            Err(NetworkError::ByteLimit)
        );
        network.close(unused).unwrap();
        network.revoke();
        network.revoke();
        assert_eq!(network.open(TcpFamily::Ipv4), Err(NetworkError::Closed));
        assert_eq!(network.write(socket, b""), Err(NetworkError::Closed));
        peer.join().unwrap();
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn tcp_drop_closes_connecting_handles_and_invalid_policy_never_opens() {
        use std::io::Read;
        use std::net::{Ipv4Addr, TcpListener};
        use std::time::Duration;

        assert_eq!(
            TcpEndpoint::ipv4([127, 0, 0, 1], 0),
            Err(NetworkError::InvalidEndpoint)
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let endpoint =
            TcpEndpoint::ipv4([127, 0, 0, 1], listener.local_addr().unwrap().port()).unwrap();
        assert!(matches!(
            BoundedTcp::<_, 2, 2>::new(LinuxTcpBackend, &[endpoint, endpoint], 1, 10),
            Err(NetworkError::InvalidEndpoint)
        ));
        let mut network: BoundedTcp<_, 1, 2> =
            BoundedTcp::new(LinuxTcpBackend, &[endpoint], 1, 100).unwrap();
        let wrong_family = network.open(TcpFamily::Ipv6).unwrap();
        assert_eq!(
            network.connect(wrong_family, endpoint),
            Err(NetworkError::InvalidEndpoint)
        );
        network.close(wrong_family).unwrap();
        assert_eq!(
            network.close(wrong_family),
            Err(NetworkError::InvalidDescriptor)
        );
        let socket = network.open(TcpFamily::Ipv4).unwrap();
        network.connect(socket, endpoint).unwrap();
        // Drop revokes a connect before the caller has waited for readiness.
        drop(network);
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn tcp_loopback_roundtrip_metadata_and_budget() {
        use std::io::{Read, Write};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        for address in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let listener = TcpListener::bind((address, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let endpoint = match address {
                IpAddr::V4(ip) => TcpEndpoint::ipv4(ip.octets(), port).unwrap(),
                IpAddr::V6(ip) => TcpEndpoint::ipv6(ip.octets(), port).unwrap(),
            };
            let (ready_tx, ready_rx) = mpsc::channel();
            let (reply_tx, reply_rx) = mpsc::channel();
            let peer = std::thread::spawn(move || {
                let (mut stream, remote) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut request = [0u8; 4];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"ping");
                assert_eq!(stream.read(&mut [0u8]).unwrap(), 0); // Ordinary write half-close.
                ready_tx.send(remote).unwrap();
                reply_rx.recv_timeout(Duration::from_secs(3)).unwrap();
                stream.write_all(b"pong").unwrap();
            });
            let mut network: BoundedTcp<_, 1, 1> =
                BoundedTcp::new(LinuxTcpBackend, &[endpoint], 1, 7).unwrap();
            let socket = network.open(endpoint.family).unwrap();
            network.connect(socket, endpoint).unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            while !network.readiness(socket).unwrap().writable {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(network.socket_error(socket), Ok(0));
            assert_eq!(network.endpoint(socket, true), Ok(endpoint));
            network.set_nodelay(socket, true).unwrap();
            network.set_nodelay(socket, false).unwrap();
            assert_eq!(network.write(socket, b"ping"), Ok(4));
            network.shutdown(socket, false, true).unwrap();
            let remote = ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            let local = network.endpoint(socket, false).unwrap();
            assert_eq!(local.port, remote.port());
            assert_eq!(local.family, endpoint.family);
            assert_eq!(local.address, endpoint.address);
            let mut reply = [0u8; 16];
            assert_eq!(
                network.read(socket, &mut reply),
                Err(NetworkError::WouldBlock)
            );
            assert_eq!(network.remaining_bytes(), 3);
            reply_tx.send(()).unwrap();
            let mut used = 0;
            while used < 3 {
                match network.read(socket, &mut reply[used..]) {
                    Ok(count) => {
                        assert_ne!(count, 0);
                        used += count;
                    }
                    Err(NetworkError::WouldBlock) => {
                        assert!(Instant::now() < deadline);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    other => panic!("ordinary reply failed: {other:?}"),
                }
            }
            assert_eq!(&reply[..used], b"pon");
            assert_eq!(network.remaining_bytes(), 0);
            assert_eq!(network.write(socket, b"x"), Err(NetworkError::ByteLimit));
            assert_eq!(
                network.read(socket, &mut reply),
                Err(NetworkError::ByteLimit)
            );
            assert_eq!(network.write(socket, b""), Ok(0));
            assert_eq!(network.read(socket, &mut []), Ok(0));
            network.close(socket).unwrap();
            peer.join().unwrap();
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn tcp_refused_connect_preserves_budget_and_releases_the_slot() {
        use std::os::fd::FromRawFd;
        use std::time::{Duration, Instant};

        // Keep a port bound without listening, so another process cannot
        // acquire the test destination between selecting it and connecting.
        let fd = unsafe { LinuxTcpBackend::call(41, [2, 1 | 0x80000, 6, 0, 0, 0]) };
        assert!(fd >= 0);
        let _bound = unsafe { std::fs::File::from_raw_fd(fd as i32) };
        let mut address = [0u8; 16];
        address[..2].copy_from_slice(&2u16.to_ne_bytes());
        address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(
            unsafe {
                LinuxTcpBackend::call(49, [fd as usize, address.as_ptr() as usize, 16, 0, 0, 0])
            },
            0
        );
        let endpoint = LinuxTcpBackend
            .endpoint(LinuxTcpHandle(fd as i32), false)
            .unwrap();
        let mut network: BoundedTcp<_, 1, 1> =
            BoundedTcp::new(LinuxTcpBackend, &[endpoint], 1, 17).unwrap();
        let socket = network.open(TcpFamily::Ipv4).unwrap();
        match network.connect(socket, endpoint) {
            Ok(()) => {
                let deadline = Instant::now() + Duration::from_secs(3);
                loop {
                    let ready = network.readiness(socket).unwrap();
                    if ready.writable || ready.error || ready.hangup {
                        break;
                    }
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(1));
                }
                assert_eq!(network.socket_error(socket), Ok(111));
            }
            Err(error) => assert_eq!(error, NetworkError::Backend(111)),
        }
        assert_eq!(network.remaining_bytes(), 17);
        network.close(socket).unwrap();
        assert_eq!(network.open(TcpFamily::Ipv4), Ok(socket));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn tcp_loopback_close_drop_and_revoke() {
        use std::io::Read;
        use std::net::{Ipv4Addr, TcpListener};
        use std::time::Duration;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let endpoint =
            TcpEndpoint::ipv4([127, 0, 0, 1], listener.local_addr().unwrap().port()).unwrap();
        for completion in 0..3 {
            let mut network: BoundedTcp<_, 1, 2> =
                BoundedTcp::new(LinuxTcpBackend, &[endpoint], 1, 16).unwrap();
            let socket = network.open(TcpFamily::Ipv4).unwrap();
            assert_eq!(
                network.open(TcpFamily::Ipv4),
                Err(NetworkError::DescriptorLimit)
            );
            network.connect(socket, endpoint).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            if completion == 0 {
                network.close(socket).unwrap();
            }
            if completion == 1 {
                network.revoke();
                network.revoke();
            }
            drop(network);
            assert_eq!(peer.read(&mut [0u8]).unwrap(), 0);
        }
    }

    #[test]
    fn raw_index_is_invalid_descriptor() {
        let mut registry: DeviceRegistry<4, 4> = DeviceRegistry::new();
        registry
            .assign(1, 10, DeviceName::new(b"null").unwrap(), DeviceKind::Null)
            .unwrap();
        let _fd = registry.open(1, b"null").unwrap();
        assert_eq!(
            registry.write(1, 0, b"x"),
            Err(DeviceError::InvalidDescriptor)
        );
        let mut bytes = [0u8; 4];
        assert_eq!(
            registry.read(1, 0, &mut bytes, &mut entropy()),
            Err(DeviceError::InvalidDescriptor)
        );
    }

    #[test]
    fn close_invalidates_and_frees_slot() {
        let mut registry: DeviceRegistry<4, 4> = DeviceRegistry::new();
        registry
            .assign(1, 10, DeviceName::new(b"null").unwrap(), DeviceKind::Null)
            .unwrap();
        let fd = registry.open(1, b"null").unwrap();
        assert_eq!(registry.close(1, fd), Ok(()));
        assert_eq!(
            registry.write(1, fd, b"x"),
            Err(DeviceError::InvalidDescriptor)
        );
        assert_eq!(registry.open(1, b"null").unwrap(), fd);
    }

    #[test]
    fn device_name_and_frame_size_boundaries_are_exact() {
        let ok = [b'a'; MAX_DEVICE_NAME];
        assert!(DeviceName::new(&ok).is_ok());
        let over = [b'a'; MAX_DEVICE_NAME + 1];
        assert_eq!(DeviceName::new(&over), Err(DeviceError::InvalidName));
        let mut net: IsolatedNetwork<2> = IsolatedNetwork::new();
        let frame = [b'x'; MAX_FRAME_SIZE];
        assert!(net.send(&frame).is_ok());
        let over = [b'x'; MAX_FRAME_SIZE + 1];
        assert_eq!(net.send(&over), Err(DeviceError::FrameTooLarge));
    }

    #[test]
    fn partition_range_accepts_exact_fit_and_rejects_past_end() {
        let mut partition = Partition::new(block(), 16, 16, false).unwrap();
        assert!(partition.write_at(14, b"xx").is_ok());
        assert!(partition.read_at(14, &mut [0; 2]).is_ok());
        assert!(partition.read_at(16, &mut []).is_ok());
        assert_eq!(partition.write_at(15, b"xx"), Err(DeviceError::OutOfRange));
        assert_eq!(
            partition.read_at(16, &mut [0; 1]),
            Err(DeviceError::OutOfRange)
        );
    }

    #[test]
    fn views_project_only_the_requesting_instance() {
        let mut registry: DeviceRegistry<8, 8> = DeviceRegistry::new();
        registry
            .assign(1, 10, DeviceName::new(b"null").unwrap(), DeviceKind::Null)
            .unwrap();
        registry
            .assign(2, 11, DeviceName::new(b"zero").unwrap(), DeviceKind::Zero)
            .unwrap();
        let pad = DeviceView {
            name: DeviceName::new(b"unused").unwrap(),
            kind: DeviceKind::Null,
            major: 0,
            minor: 0,
        };
        let mut out = [pad; 4];
        assert_eq!(registry.views(1, &mut out), 1);
        assert_eq!(out[0].name.as_bytes(), b"null");
        assert_eq!(out[0].kind, DeviceKind::Null);
        assert_eq!(registry.views(2, &mut out), 1);
        assert_eq!(out[0].name.as_bytes(), b"zero");
        assert_eq!(out[0].kind, DeviceKind::Zero);
        assert_eq!(registry.views(99, &mut out), 0);
    }

    #[test]
    fn receive_rejects_small_buffer_and_reports_closed_and_empty() {
        let mut net: IsolatedNetwork<2> = IsolatedNetwork::new();
        // empty queue
        assert_eq!(net.receive(&mut [0; 8]), Err(DeviceError::QueueEmpty));
        net.send(b"hello").unwrap();
        // buffer too small for the queued frame
        assert_eq!(net.receive(&mut [0; 4]), Err(DeviceError::InvalidPayload));
        // exact-fit buffer succeeds
        let mut buf = [0; 5];
        assert_eq!(net.receive(&mut buf), Ok(5));
        assert_eq!(&buf, b"hello");
        // now empty again
        assert_eq!(net.receive(&mut [0; 8]), Err(DeviceError::QueueEmpty));
        // closed network rejects receive
        net.close();
        assert_eq!(net.receive(&mut [0; 8]), Err(DeviceError::Closed));
    }

    #[test]
    fn views_truncate_to_output_capacity_without_overflow() {
        let mut registry: DeviceRegistry<8, 8> = DeviceRegistry::new();
        for i in 0..4u64 {
            let name = [b'a' + i as u8; 4];
            registry
                .assign(1, 10 + i, DeviceName::new(&name).unwrap(), DeviceKind::Null)
                .unwrap();
        }
        // capacity 2: only first two projected, count capped at capacity
        let pad = DeviceView {
            name: DeviceName::new(b"pad").unwrap(),
            kind: DeviceKind::Null,
            major: 0,
            minor: 0,
        };
        let mut small = [pad; 2];
        assert_eq!(registry.views(1, &mut small), 2);
        assert_eq!(small[0].name.as_bytes(), b"aaaa");
        assert_eq!(small[1].name.as_bytes(), b"bbbb");
        // zero capacity projects nothing
        let mut none: [DeviceView; 0] = [];
        assert_eq!(registry.views(1, &mut none), 0);
        // full capacity sees all four in assignment order
        let mut full = [pad; 4];
        assert_eq!(registry.views(1, &mut full), 4);
        assert_eq!(full[3].name.as_bytes(), b"dddd");
    }

    #[test]
    fn views_pin_major_minor_projection_and_output_cap() {
        let mut registry: DeviceRegistry<8, 8> = DeviceRegistry::new();
        registry
            .assign(1, 10, DeviceName::new(b"zero").unwrap(), DeviceKind::Zero)
            .unwrap();
        registry
            .assign(1, 11, DeviceName::new(b"rand").unwrap(), DeviceKind::Random)
            .unwrap();
        registry
            .assign(2, 12, DeviceName::new(b"null").unwrap(), DeviceKind::Null)
            .unwrap();
        let pad = DeviceView {
            name: DeviceName::new(b"pad").unwrap(),
            kind: DeviceKind::Null,
            major: 9,
            minor: 9,
        };
        let mut out = [pad; 4];
        assert_eq!(registry.views(1, &mut out), 2);
        // fixed pseudo-device numbers
        assert_eq!((out[0].major, out[0].minor), (1, 5));
        assert_eq!((out[1].major, out[1].minor), (1, 8));
        // untouched tail
        assert_eq!((out[2].major, out[2].minor), (9, 9));
        // output smaller than the instance's device count: capped
        let mut small = [pad; 1];
        assert_eq!(registry.views(1, &mut small), 1);
        assert_eq!(small[0].name.as_bytes(), b"zero");
        // empty output
        assert_eq!(registry.views(1, &mut []), 0);
    }

    #[test]
    fn random_reads_are_deterministic_per_state_and_zero_fills() {
        let mut a: DeviceRegistry<4, 4> = DeviceRegistry::new();
        a.assign(1, 10, DeviceName::new(b"rand").unwrap(), DeviceKind::Random)
            .unwrap();
        a.assign(1, 11, DeviceName::new(b"zero").unwrap(), DeviceKind::Zero)
            .unwrap();
        let ra = a.open(1, b"rand").unwrap();
        let za = a.open(1, b"zero").unwrap();
        let mut b: DeviceRegistry<4, 4> = DeviceRegistry::new();
        b.assign(1, 10, DeviceName::new(b"rand").unwrap(), DeviceKind::Random)
            .unwrap();
        let rb = b.open(1, b"rand").unwrap();
        // Random bytes come from the entropy source: equal source states
        // give equal bytes, and the next read draws new ones.
        let (mut sa, mut sb) = (entropy(), entropy());
        let mut x = [0u8; 8];
        let mut y = [0u8; 8];
        assert_eq!(a.read(1, ra, &mut x, &mut sa), Ok(8));
        assert_eq!(b.read(1, rb, &mut y, &mut sb), Ok(8));
        assert_eq!(x, y);
        let mut z = [0u8; 8];
        assert_eq!(a.read(1, ra, &mut z, &mut sa), Ok(8));
        assert_ne!(x, z);
        let mut w = [0xAAu8; 5];
        assert_eq!(a.read(1, za, &mut w, &mut sa), Ok(5));
        assert_eq!(w, [0u8; 5]);
        assert_eq!(sa.calls, 2);
    }

    #[test]
    fn device_write_policy_per_kind_is_exact() {
        let mut registry: DeviceRegistry<8, 8> = DeviceRegistry::new();
        for (backend, name, kind) in [
            (10u64, &b"null"[..], DeviceKind::Null),
            (11, &b"zero"[..], DeviceKind::Zero),
            (12, &b"rand"[..], DeviceKind::Random),
        ] {
            registry
                .assign(1, backend, DeviceName::new(name).unwrap(), kind)
                .unwrap();
        }
        let null = registry.open(1, b"null").unwrap();
        let zero = registry.open(1, b"zero").unwrap();
        let rand = registry.open(1, b"rand").unwrap();
        // null swallows writes and reports the full length
        assert_eq!(registry.write(1, null, b"abc"), Ok(3));
        assert_eq!(registry.write(1, null, b""), Ok(0));
        // zero is a read-only surface; random accepts and discards writes,
        // as Linux does without crediting entropy
        assert_eq!(
            registry.write(1, zero, b"abc"),
            Err(DeviceError::PermissionDenied)
        );
        assert_eq!(registry.write(1, rand, b"abc"), Ok(3));
        // foreign instance cannot reach the descriptor
        assert!(registry.write(2, null, b"abc").is_err());
    }

    #[test]
    fn random_read_pins_entropy_source_bytes() {
        let mut registry: DeviceRegistry<8, 8> = DeviceRegistry::new();
        registry
            .assign(
                1,
                10,
                DeviceName::new(b"random").unwrap(),
                DeviceKind::Random,
            )
            .unwrap();
        let fd = registry.open(1, b"random").unwrap();
        let mut source = entropy();
        let mut buf = [0u8; 4];
        registry.read(1, fd, &mut buf, &mut source).unwrap();
        // the device passes the entropy source's bytes through unchanged
        assert_eq!(buf, [0x81, 0x82, 0x83, 0x84]);
        // a second read draws from the source again
        let mut buf2 = [0u8; 4];
        registry.read(1, fd, &mut buf2, &mut source).unwrap();
        assert_ne!(buf, buf2);
    }

    #[test]
    fn partition_size_reports_len_and_flush_reaches_backend() {
        // size is the partition length, not the backend length nor a constant
        let p = Partition::new(block(), 16, 16, false).unwrap();
        assert_eq!(p.size(), 16);
        let q = Partition::new(block(), 0, 32, true).unwrap();
        assert_eq!(q.size(), 32);
        // an empty partition is rejected outright
        assert!(matches!(
            Partition::new(block(), 0, 0, false),
            Err(DeviceError::OutOfRange)
        ));
        // flush propagates to the backend and fails once closed
        let mut w = Partition::new(block(), 0, 32, false).unwrap();
        w.write_at(0, b"data").unwrap();
        w.flush().unwrap();
        assert_eq!(w.backend.flushes, 1);
        w.close().unwrap();
        assert_eq!(w.backend.flushes, 2);
        assert!(w.backend.closed);
        assert!(matches!(w.flush(), Err(DeviceError::Closed)));
        assert_eq!(w.backend.flushes, 2);
    }

    #[test]
    fn block_backend_is_empty_tracks_length_exactly() {
        let empty = MemoryBlock {
            bytes: Vec::new(),
            flushes: 0,
            closed: false,
        };
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        let one = MemoryBlock {
            bytes: vec![0u8],
            flushes: 0,
            closed: false,
        };
        assert!(!one.is_empty());
        assert_eq!(one.len(), 1);
        let many = MemoryBlock {
            bytes: vec![0u8; 8],
            flushes: 0,
            closed: false,
        };
        assert!(!many.is_empty());
    }

    #[test]
    fn network_view_minor_is_one_based_and_receive_ring_wraps_in_order() {
        let mut registry: DeviceRegistry<8, 8> = DeviceRegistry::new();
        registry
            .assign(
                1,
                30,
                DeviceName::new(b"net0").unwrap(),
                DeviceKind::Network,
            )
            .unwrap();
        registry
            .assign(
                1,
                31,
                DeviceName::new(b"net1").unwrap(),
                DeviceKind::Network,
            )
            .unwrap();
        let pad = DeviceView {
            name: DeviceName::new(b"pad").unwrap(),
            kind: DeviceKind::Null,
            major: 9,
            minor: 9,
        };
        let mut out = [pad; 2];
        assert_eq!(registry.views(1, &mut out), 2);
        // network views: major 0, minor = slot index + 1 (one-based)
        assert_eq!((out[0].major, out[0].minor), (0, 1));
        assert_eq!((out[1].major, out[1].minor), (0, 2));
        // ring wrap: fill 2, drain 1, refill 1 -> FIFO order preserved across wrap
        let mut net: IsolatedNetwork<2> = IsolatedNetwork::new();
        net.send(b"aa").unwrap();
        net.send(b"bb").unwrap();
        let mut buf = [0u8; 2];
        assert_eq!(net.receive(&mut buf), Ok(2));
        assert_eq!(&buf, b"aa");
        net.send(b"cc").unwrap();
        assert_eq!(net.receive(&mut buf), Ok(2));
        assert_eq!(&buf, b"bb");
        assert_eq!(net.receive(&mut buf), Ok(2));
        assert_eq!(&buf, b"cc");
        assert_eq!(net.receive(&mut buf), Err(DeviceError::QueueEmpty));
    }
}
