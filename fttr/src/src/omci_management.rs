//! OpenWrt private OMCI V0 client, independent of the OMCI transport.
pub(crate) mod reconcile;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{self, Read};

pub(crate) const CAPS: u8 = 0x30;
pub(crate) const SNAP_OPEN: u8 = 0x31;
pub(crate) const SNAP_READ: u8 = 0x32;
pub(crate) const SNAP_CLOSE: u8 = 0x33;
pub(crate) const TX_BEGIN: u8 = 0x34;
pub(crate) const TX_PUT: u8 = 0x35;
pub(crate) const TX_PREPARE: u8 = 0x36;
pub(crate) const TX_ADVANCE: u8 = 0x37;
pub(crate) const TX_STATUS: u8 = 0x38;
pub(crate) const TX_CONFIRM: u8 = 0x39;
pub(crate) const TX_ABORT: u8 = 0x3a;
const VERSION: u8 = 0;
const MAX_SNAPSHOT: usize = 65_536;
const READ_PAGE: usize = 250;
pub(crate) const PUT_PAGE: usize = 234;
pub(crate) type Id = [u8; 16];
const ZERO: Id = [0; 16];

pub(crate) struct SecretBytes(pub Vec<u8>);

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

pub(crate) fn application_error(bytes: &[u8]) -> Option<u8> {
    match bytes {
        [VERSION, code @ 1..=10] => Some(*code),
        _ => None,
    }
}

pub(crate) fn validate_request(bytes: &[u8]) -> bool {
    match bytes {
        [CAPS, VERSION] => true,
        [SNAP_OPEN, VERSION, ref body @ ..] if body.len() == 33 => {
            body[..16] != ZERO
                && match body[16] {
                    0 => body[17..] == ZERO,
                    1 => body[17..] != ZERO,
                    _ => false,
                }
        }
        [SNAP_READ, VERSION, ref body @ ..] if body.len() == 20 => body[..16] != [0; 16],
        [SNAP_CLOSE | TX_PREPARE | TX_STATUS | TX_ABORT, VERSION, id @ ..] => {
            id.len() == 16 && id != ZERO
        }
        [TX_BEGIN, VERSION, body @ ..] if body.len() == 100 => {
            body[..16] != ZERO
                && body[16..32] != ZERO
                && (1..=MAX_SNAPSHOT as u32)
                    .contains(&u32::from_be_bytes(body[64..68].try_into().unwrap()))
        }
        [TX_PUT, VERSION, body @ ..] => (21..=254).contains(&body.len()) && body[..16] != ZERO,
        [TX_ADVANCE, VERSION, body @ ..] if body.len() == 33 => {
            body[..16] != ZERO
                && match body[16] {
                    1 => body[17..] == ZERO,
                    2 => body[17..] != ZERO,
                    _ => false,
                }
        }
        [TX_CONFIRM, VERSION, body @ ..] if body.len() == 32 => {
            body[..16] != ZERO && body[16..] != ZERO
        }
        _ => false,
    }
}

pub(crate) fn response_body(op: u8, bytes: &[u8]) -> io::Result<&[u8]> {
    match bytes {
        [VERSION, 0, body @ ..]
            if match op {
                CAPS => body.len() == 35,
                SNAP_OPEN => body.len() == 36,
                SNAP_READ => (5..=4 + READ_PAGE).contains(&body.len()),
                SNAP_CLOSE => body.is_empty(),
                TX_BEGIN..=TX_ABORT => Status::decode(body).is_ok(),
                _ => false,
            } =>
        {
            Ok(body)
        }
        [VERSION, code @ 1..=10] => Err(io::Error::other(format!("OMCI management result {code}"))),
        _ => Err(invalid("invalid OMCI management reply")),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum State {
    Receiving = 1,
    Preparing,
    Prepared,
    ApplyingNetwork,
    NetworkObserve,
    ApplyingFinal,
    FinalObserve,
    Confirmed,
    Stopping,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Reason {
    None,
    Timeout,
    Cancelled,
    ConfigConflict,
    CapabilityOrTopology,
    InvalidPlan,
    CommitFailed,
    ReloadFailed,
    VerifyFailed,
    EpochChanged,
    Disabled,
    Limit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Effect {
    None,
    Committed,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Status {
    pub state: State,
    pub reason: Reason,
    pub effect: Effect,
    pub received: u32,
    pub remaining_s: u16,
}

impl Status {
    pub fn decode(body: &[u8]) -> io::Result<Self> {
        let [state @ 1..=10, reason @ 0..=11, effect @ 0..=2, a, b, c, d, hi, lo] = *body else {
            return Err(invalid("invalid OMCI transaction status"));
        };
        let received = u32::from_be_bytes([a, b, c, d]);
        let remaining_s = u16::from_be_bytes([hi, lo]);
        if received as usize > MAX_SNAPSHOT
            || remaining_s > 600
            || (matches!(state, 1..=3 | 8 | 10) && remaining_s != 0)
            || (state <= 3 && effect != 0)
            || (state == 8 && effect == 2)
            || (state <= 8 && reason != 0)
        {
            return Err(invalid("inconsistent OMCI transaction status"));
        }
        Ok(Self {
            state: [
                State::Receiving,
                State::Preparing,
                State::Prepared,
                State::ApplyingNetwork,
                State::NetworkObserve,
                State::ApplyingFinal,
                State::FinalObserve,
                State::Confirmed,
                State::Stopping,
                State::Stopped,
            ][usize::from(state - 1)],
            reason: [
                Reason::None,
                Reason::Timeout,
                Reason::Cancelled,
                Reason::ConfigConflict,
                Reason::CapabilityOrTopology,
                Reason::InvalidPlan,
                Reason::CommitFailed,
                Reason::ReloadFailed,
                Reason::VerifyFailed,
                Reason::EpochChanged,
                Reason::Disabled,
                Reason::Limit,
            ][reason as usize],
            effect: [Effect::None, Effect::Committed, Effect::Unknown][effect as usize],
            received,
            remaining_s,
        })
    }
}

pub(crate) fn transaction_status(
    exchange: &mut (impl FnMut(&[u8]) -> io::Result<Vec<u8>> + ?Sized),
    operation: u8,
    tx: Id,
) -> io::Result<Status> {
    let mut request = [0; 18];
    request[..2].copy_from_slice(&[operation, VERSION]);
    request[2..].copy_from_slice(&tx);
    if !matches!(operation, TX_STATUS | TX_ABORT) || !validate_request(&request) {
        return Err(invalid("invalid V0 settlement request"));
    }
    Status::decode(&exchange(&request)?)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Serialize)]
pub struct Capabilities {
    pub boot_id: Id,
    pub flags: u16,
    pub packages: u8,
    pub max_snapshot: u32,
    pub max_plan: u32,
    pub apply_s: u16,
    pub schema: u16,
    pub max_objects: u16,
    pub max_checks: u16,
}

impl Capabilities {
    pub(crate) fn decode(body: &[u8]) -> io::Result<Self> {
        if body.len() != 35 {
            return Err(invalid("invalid OMCI management capabilities"));
        }
        let caps = Self {
            flags: u16::from_be_bytes(body[0..2].try_into().unwrap()),
            boot_id: body[2..18].try_into().unwrap(),
            max_snapshot: u32::from_be_bytes(body[18..22].try_into().unwrap()),
            max_plan: u32::from_be_bytes(body[22..26].try_into().unwrap()),
            apply_s: u16::from_be_bytes(body[26..28].try_into().unwrap()),
            packages: body[28],
            schema: u16::from_be_bytes(body[29..31].try_into().unwrap()),
            max_objects: u16::from_be_bytes(body[31..33].try_into().unwrap()),
            max_checks: u16::from_be_bytes(body[33..35].try_into().unwrap()),
        };
        let write = caps.flags & 1 != 0;
        if caps.boot_id == [0; 16]
            || caps.schema != 0
            || caps.flags & !3 != 0
            || caps.packages & !0x0f != 0
            || !(1..=MAX_SNAPSHOT as u32).contains(&caps.max_snapshot)
            || caps.max_plan > MAX_SNAPSHOT as u32
            || !(1..=512).contains(&caps.max_objects)
            || if write {
                caps.flags & 2 == 0
                    || caps.max_plan == 0
                    || !(120..=600).contains(&caps.apply_s)
                    || !(1..=8192).contains(&caps.max_checks)
            } else {
                caps.max_plan != 0 || caps.apply_s != 0 || caps.max_checks != 0
            }
        {
            return Err(invalid("unsupported OMCI management capabilities"));
        }
        Ok(caps)
    }
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PackageState {
    Absent,
    Complete,
    Unreadable,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldValue {
    Text(String),
    List(Vec<String>),
    SecretPresent(bool),
    Reference(Id),
    References(Vec<Id>),
    Ports(Vec<(Id, u8)>),
    Hidden,
    Number(u16),
    Boolean(bool),
}

#[derive(Clone, Serialize)]
pub struct Object {
    pub id: Id,
    pub package: u8,
    pub kind: String,
    pub source: u8,
    pub selector: Option<String>,
    pub flags: u8,
    pub fields: Vec<(String, FieldValue)>,
}

#[derive(Clone, Serialize)]
pub struct Capability {
    pub package: u8,
    pub kind: String,
    pub actions: u8,
    pub check_mask: u16,
    pub fields: Vec<FieldCapability>,
}

#[derive(Clone, Serialize)]
pub struct FieldCapability {
    pub name: String,
    pub kind_mask: u16,
    pub allowed_text: Option<Vec<String>>,
}

#[derive(Serialize)]
pub struct Inventory {
    pub packages: [PackageState; 4],
    pub capabilities: Vec<Capability>,
    pub objects: Vec<Object>,
    pub observations: Vec<(Id, u8, u8)>,
}

/// One bounded deterministic CBOR dialect; typed readers enforce the schema
/// instead of recursively allocating arbitrary received CBOR values.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(len).ok_or_else(bad_cbor)?;
        self.0 = rest;
        Ok(value)
    }

    fn consumes(&mut self, byte: u8) -> bool {
        if let Some(rest) = self.0.strip_prefix(&[byte]) {
            self.0 = rest;
            true
        } else {
            false
        }
    }

    fn head(&mut self, major: u8) -> io::Result<usize> {
        let head = self.take(1)?[0];
        if head >> 5 != major {
            return Err(bad_cbor());
        }
        let (value, min) = match head & 31 {
            n @ 0..=23 => (u32::from(n), 0),
            24 => (u32::from(self.take(1)?[0]), 24),
            25 => (
                u16::from_be_bytes(self.take(2)?.try_into().unwrap()).into(),
                256,
            ),
            26 => (
                u32::from_be_bytes(self.take(4)?.try_into().unwrap()),
                65_536,
            ),
            _ => return Err(bad_cbor()),
        };
        if value < min || value > MAX_SNAPSHOT as u32 {
            return Err(bad_cbor());
        }
        Ok(value as usize)
    }

    fn list(&mut self) -> io::Result<usize> {
        let len = self.head(4)?;
        if len > self.0.len() {
            Err(bad_cbor())
        } else {
            Ok(len)
        }
    }

    fn array(&mut self, length: usize) -> io::Result<()> {
        if self.list()? == length {
            Ok(())
        } else {
            Err(bad_cbor())
        }
    }

    fn list_at_most(&mut self, max: usize) -> io::Result<usize> {
        let len = self.list()?;
        if len <= max {
            Ok(len)
        } else {
            Err(bad_cbor())
        }
    }

    fn integer(&mut self, max: usize) -> io::Result<usize> {
        let value = self.head(0)?;
        if value <= max {
            Ok(value)
        } else {
            Err(bad_cbor())
        }
    }

    fn id(&mut self) -> io::Result<Id> {
        if self.head(2)? != 16 {
            return Err(bad_cbor());
        }
        Ok(self.take(16)?.try_into().unwrap())
    }

    fn object_id(&mut self) -> io::Result<Id> {
        self.id().and_then(|id| {
            if id == [0; 16] {
                Err(bad_cbor())
            } else {
                Ok(id)
            }
        })
    }

    fn text(&mut self) -> io::Result<&'a str> {
        let len = self.head(3)?;
        if len > 4096 {
            return Err(bad_cbor());
        }
        std::str::from_utf8(self.take(len)?).map_err(|_| bad_cbor())
    }

    fn name(&mut self, max: usize, hyphen: bool) -> io::Result<&'a str> {
        let name = self.text()?;
        if name.is_empty()
            || name.len() > max
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || (hyphen && b == b'-'))
        {
            return Err(bad_cbor());
        }
        Ok(name)
    }

    fn field(&mut self) -> io::Result<FieldValue> {
        Ok(match self.integer(10)? {
            0 => FieldValue::Text(self.text()?.into()),
            1 => FieldValue::List(
                (0..self.list_at_most(512)?)
                    .map(|_| self.text().map(String::from))
                    .collect::<io::Result<_>>()?,
            ),
            2 => FieldValue::SecretPresent(self.boolean()?),
            3 => FieldValue::Reference(self.object_id()?),
            4 => FieldValue::References(
                (0..self.list_at_most(512)?)
                    .map(|_| self.object_id())
                    .collect::<io::Result<_>>()?,
            ),
            7 => {
                let mut seen = std::collections::BTreeSet::new();
                FieldValue::Ports(
                    (0..self.list_at_most(512)?)
                        .map(|_| {
                            self.array(2)?;
                            let port = self.object_id()?;
                            let flags = self.integer(7)? as u8;
                            if !matches!(flags, 1 | 2 | 6) || !seen.insert(port) {
                                return Err(bad_cbor());
                            }
                            Ok((port, flags))
                        })
                        .collect::<io::Result<_>>()?,
                )
            }
            8 if self.consumes(0xf6) => FieldValue::Hidden,
            9 => FieldValue::Number(self.integer(u16::MAX as usize)? as u16),
            10 => FieldValue::Boolean(self.boolean()?),
            _ => return Err(bad_cbor()),
        })
    }

    fn boolean(&mut self) -> io::Result<bool> {
        match self.take(1)?[0] {
            0xf4 => Ok(false),
            0xf5 => Ok(true),
            _ => Err(bad_cbor()),
        }
    }

    fn capability(&mut self) -> io::Result<Capability> {
        self.array(5)?;
        let package = self.integer(5)? as u8;
        if package == 0 {
            return Err(bad_cbor());
        }
        let kind = self.name(63, true)?.into();
        let actions = self.integer(7)? as u8;
        let check_mask = self.integer(0x1fe)? as u16;
        if check_mask & 1 != 0 {
            return Err(bad_cbor());
        }
        let mut fields = Vec::new();
        for _ in 0..self.list_at_most(128)? {
            self.array(3)?;
            let name = self.name(63, false)?.into();
            let kind_mask = self.integer(0x7ff)? as u16;
            let allowed_text = if self.consumes(0xf6) {
                None
            } else {
                let mut allowed = Vec::new();
                for _ in 0..self.list()? {
                    push_sorted(&mut allowed, self.text()?.into())?;
                }
                Some(allowed)
            };
            if fields
                .last()
                .is_some_and(|prev: &FieldCapability| prev.name >= name)
            {
                return Err(bad_cbor());
            }
            fields.push(FieldCapability {
                name,
                kind_mask,
                allowed_text,
            });
        }
        Ok(Capability {
            package,
            kind,
            actions,
            check_mask,
            fields,
        })
    }
}

pub(crate) fn locator_id(package: u8, kind: &str, source: u8, selector: &str) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"fttr-v0-object\0");
    hash.update([package, source, kind.len() as u8]);
    hash.update(kind.as_bytes());
    hash.update((selector.len() as u16).to_be_bytes());
    hash.update(selector.as_bytes());
    hash.finalize()[..16].try_into().unwrap()
}

fn bad_cbor() -> io::Error {
    invalid("invalid OMCI management inventory schema")
}

fn push_sorted<T: Ord>(values: &mut Vec<T>, value: T) -> io::Result<()> {
    if values.last().is_some_and(|prev| prev >= &value) {
        return Err(bad_cbor());
    }
    values.push(value);
    Ok(())
}

impl Inventory {
    #[cfg(test)]
    fn decode(document: &[u8], caps: &Capabilities) -> io::Result<Self> {
        Self::decode_for(document, caps, ZERO, 0)
    }

    fn decode_for(document: &[u8], caps: &Capabilities, tx: Id, stage: u8) -> io::Result<Self> {
        let mut r = Reader(document);
        r.array(9)?;
        if r.integer(0)? != 0
            || r.integer(1)? != usize::from(stage != 0)
            || r.id()? != caps.boot_id
            || r.id()? != tx
            || r.integer(2)? != usize::from(stage)
        {
            return Err(bad_cbor());
        }
        r.array(4)?;
        let mut packages = [PackageState::Unreadable; 4];
        for (i, state) in packages.iter_mut().enumerate() {
            r.array(2)?;
            if r.integer(4)? != i + 1 {
                return Err(bad_cbor());
            }
            *state = match r.integer(2)? {
                0 => PackageState::Absent,
                1 => PackageState::Complete,
                _ => PackageState::Unreadable,
            };
        }
        let mut capabilities = Vec::new();
        let capability_count = r.list_at_most(512)?;
        if stage != 0 && capability_count != 0 {
            return Err(bad_cbor());
        }
        for _ in 0..capability_count {
            let item = r.capability()?;
            if capabilities.last().is_some_and(|prev: &Capability| {
                (prev.package, &prev.kind) >= (item.package, &item.kind)
            }) {
                return Err(bad_cbor());
            }
            capabilities.push(item);
        }
        let mut objects = Vec::new();
        for _ in 0..r.list_at_most(caps.max_objects as usize)? {
            r.array(7)?;
            let id = r.object_id()?;
            let package = r.integer(5)? as u8;
            if package == 0
                || (package < 5 && packages[usize::from(package - 1)] != PackageState::Complete)
            {
                return Err(bad_cbor());
            }
            let kind = r.name(63, true)?;
            let source = r.integer(3)? as u8;
            let selector = match source {
                0 => Some(r.name(255, false)?),
                1 | 2 => {
                    let name = r.text()?;
                    if name.is_empty() || name.len() > 255 || name.chars().any(char::is_control) {
                        return Err(bad_cbor());
                    }
                    Some(name)
                }
                _ if r.consumes(0xf6) => None,
                _ => return Err(bad_cbor()),
            };
            let flags = r.integer(0xf)? as u8;
            if (package == 5) != (source == 2)
                || (flags & 8 != 0 && (package != 1 || source != 3))
                || selector.is_some_and(|name| locator_id(package, kind, source, name) != id)
            {
                return Err(bad_cbor());
            }
            let mut fields = Vec::new();
            for _ in 0..r.list_at_most(128)? {
                r.array(3)?;
                let name = r.name(63, false)?.into();
                if fields.last().is_some_and(|(last, _)| last >= &name) {
                    return Err(bad_cbor());
                }
                fields.push((name, r.field()?));
            }
            if objects.last().is_some_and(|prev: &Object| prev.id >= id) {
                return Err(bad_cbor());
            }
            objects.push(Object {
                id,
                package,
                kind: kind.into(),
                source,
                selector: selector.map(String::from),
                flags,
                fields,
            });
        }
        let mut observations = Vec::new();
        for _ in 0..r.list_at_most(if stage == 0 {
            0
        } else {
            caps.max_checks as usize
        })? {
            r.array(3)?;
            let id = r.object_id()?;
            let check = r.integer(8)? as u8;
            if check == 0
                || observations
                    .last()
                    .is_some_and(|&(prev, last, _)| (prev, last) >= (id, check))
            {
                return Err(bad_cbor());
            }
            observations.push((id, check, r.integer(3)? as u8));
        }
        if !r.0.is_empty() {
            return Err(bad_cbor());
        }
        Ok(Self {
            packages,
            capabilities,
            objects,
            observations,
        })
    }
}

/// The supplied exchanger returns the validated operation body (without the
/// 2-byte application header). Each call is one separately guarded OMCI lease.
pub fn capabilities(
    exchange: &mut (impl FnMut(&[u8]) -> io::Result<Vec<u8>> + ?Sized),
) -> io::Result<Capabilities> {
    Capabilities::decode(&exchange(&[CAPS, VERSION])?)
}

pub fn collect(
    exchange: &mut (impl FnMut(&[u8]) -> io::Result<Vec<u8>> + ?Sized),
) -> io::Result<(Capabilities, Inventory)> {
    let caps = capabilities(exchange)?;
    let inventory = collect_full(exchange, &caps)?;
    Ok((caps, inventory))
}

pub(crate) fn collect_full(
    exchange: &mut (impl FnMut(&[u8]) -> io::Result<Vec<u8>> + ?Sized),
    caps: &Capabilities,
) -> io::Result<Inventory> {
    Ok(collect_baseline(exchange, caps)?.1)
}

pub(crate) fn collect_baseline(
    exchange: &mut (impl FnMut(&[u8]) -> io::Result<Vec<u8>> + ?Sized),
    caps: &Capabilities,
) -> io::Result<(Id, Inventory)> {
    let id = random_id()?;
    let inventory = collect_snapshot(exchange, caps, id, ZERO, 0)?;
    Ok((id, inventory))
}

pub(crate) fn collect_stage(
    exchange: &mut (impl FnMut(&[u8]) -> io::Result<Vec<u8>> + ?Sized),
    caps: &Capabilities,
    tx: Id,
    stage: u8,
) -> io::Result<(Id, Inventory)> {
    if !matches!(stage, 1 | 2) || tx == ZERO {
        return Err(invalid("invalid V0 stage observation request"));
    }
    let id = random_id()?;
    let inventory = collect_snapshot(exchange, caps, id, tx, stage)?;
    Ok((id, inventory))
}

pub(crate) fn tx_begin(
    exchange: &mut (impl FnMut(&[u8]) -> io::Result<Vec<u8>> + ?Sized),
    tx: Id,
    baseline: Id,
    revision: [u8; 32],
    size: u32,
    digest: [u8; 32],
) -> io::Result<Status> {
    let mut request = [0; 102];
    request[..2].copy_from_slice(&[TX_BEGIN, VERSION]);
    request[2..18].copy_from_slice(&tx);
    request[18..34].copy_from_slice(&baseline);
    request[34..66].copy_from_slice(&revision);
    request[66..70].copy_from_slice(&size.to_be_bytes());
    request[70..102].copy_from_slice(&digest);
    if !validate_request(&request) {
        return Err(invalid("invalid V0 TX_BEGIN request"));
    }
    Status::decode(&exchange(&request)?)
}

pub(crate) fn tx_put_all(
    exchange: &mut (impl FnMut(&[u8]) -> io::Result<Vec<u8>> + ?Sized),
    tx: Id,
    plan: &[u8],
) -> io::Result<Status> {
    if plan.is_empty() || plan.len() > MAX_SNAPSHOT {
        return Err(invalid("invalid V0 plan size"));
    }
    let mut offset = 0usize;
    let mut last = None;
    let mut request = [0u8; 22 + PUT_PAGE];
    request[..2].copy_from_slice(&[TX_PUT, VERSION]);
    request[2..18].copy_from_slice(&tx);
    while offset < plan.len() {
        let chunk = &plan[offset..(offset + PUT_PAGE).min(plan.len())];
        request[18..22].copy_from_slice(&(offset as u32).to_be_bytes());
        request[22..22 + chunk.len()].copy_from_slice(chunk);
        let frame = &request[..22 + chunk.len()];
        let status = if validate_request(frame) {
            Status::decode(&exchange(frame)?)
        } else {
            Err(invalid("invalid V0 TX_PUT request"))
        };
        request[22..22 + chunk.len()].fill(0);
        let status = status?;
        if (status.received as usize) < offset + chunk.len() {
            return Err(invalid("V0 TX_PUT did not acknowledge uploaded prefix"));
        }
        offset += chunk.len();
        last = Some(status);
    }
    last.ok_or_else(|| invalid("empty V0 TX_PUT"))
}

pub(crate) fn tx_prepare(
    exchange: &mut (impl FnMut(&[u8]) -> io::Result<Vec<u8>> + ?Sized),
    tx: Id,
) -> io::Result<Status> {
    let mut request = [0; 18];
    request[..2].copy_from_slice(&[TX_PREPARE, VERSION]);
    request[2..].copy_from_slice(&tx);
    if !validate_request(&request) {
        return Err(invalid("invalid V0 TX_PREPARE request"));
    }
    Status::decode(&exchange(&request)?)
}

pub(crate) fn tx_advance(
    exchange: &mut (impl FnMut(&[u8]) -> io::Result<Vec<u8>> + ?Sized),
    tx: Id,
    stage: u8,
    evidence: Id,
) -> io::Result<Status> {
    let mut request = [0; 35];
    request[..2].copy_from_slice(&[TX_ADVANCE, VERSION]);
    request[2..18].copy_from_slice(&tx);
    request[18] = stage;
    request[19..35].copy_from_slice(&evidence);
    if !validate_request(&request) {
        return Err(invalid("invalid V0 TX_ADVANCE request"));
    }
    Status::decode(&exchange(&request)?)
}

pub(crate) fn tx_confirm(
    exchange: &mut (impl FnMut(&[u8]) -> io::Result<Vec<u8>> + ?Sized),
    tx: Id,
    evidence: Id,
) -> io::Result<Status> {
    let mut request = [0; 34];
    request[..2].copy_from_slice(&[TX_CONFIRM, VERSION]);
    request[2..18].copy_from_slice(&tx);
    request[18..34].copy_from_slice(&evidence);
    if !validate_request(&request) {
        return Err(invalid("invalid V0 TX_CONFIRM request"));
    }
    Status::decode(&exchange(&request)?)
}

pub(crate) fn random_id() -> io::Result<Id> {
    let mut random = std::fs::File::open("/dev/urandom")?;
    let mut id = ZERO;
    while id == ZERO {
        random.read_exact(&mut id)?;
    }
    Ok(id)
}

fn collect_snapshot(
    exchange: &mut (impl FnMut(&[u8]) -> io::Result<Vec<u8>> + ?Sized),
    caps: &Capabilities,
    id: Id,
    tx: Id,
    stage: u8,
) -> io::Result<Inventory> {
    let mut open = [0; 35];
    open[..2].copy_from_slice(&[SNAP_OPEN, VERSION]);
    open[2..18].copy_from_slice(&id);
    open[18] = u8::from(stage != 0);
    open[19..].copy_from_slice(&tx);
    let result = (|| {
        let info = exchange(&open)?;
        if info.len() != 36 {
            return Err(invalid("invalid OMCI snapshot header"));
        }
        let len = u32::from_be_bytes(info[..4].try_into().unwrap()) as usize;
        if len == 0 || len > caps.max_snapshot as usize {
            return Err(invalid("invalid OMCI snapshot length"));
        }
        let mut document = Vec::with_capacity(len);
        let mut read = [0; 22];
        read[..2].copy_from_slice(&[SNAP_READ, VERSION]);
        read[2..18].copy_from_slice(&id);
        while document.len() < len {
            let offset = document.len();
            read[18..].copy_from_slice(&(offset as u32).to_be_bytes());
            let page = exchange(&read)?;
            if page.len() != 4 + READ_PAGE.min(len - offset) || page[..4] != read[18..] {
                return Err(invalid("invalid OMCI snapshot page"));
            }
            document.extend_from_slice(&page[4..]);
        }
        if Sha256::digest(&document)[..] != info[4..] {
            return Err(invalid("OMCI snapshot digest mismatch"));
        }
        Inventory::decode_for(&document, caps, tx, stage)
    })();
    open[0] = SNAP_CLOSE;
    let close = exchange(&open[..18]);
    result.and_then(|inventory| close.map(|_| inventory))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps() -> Capabilities {
        let mut body = [0; 35];
        body[2..18].fill(0x11);
        body[18..22].copy_from_slice(&65_536u32.to_be_bytes());
        body[28] = 15;
        body[31..33].copy_from_slice(&512u16.to_be_bytes());
        Capabilities::decode(&body).unwrap()
    }

    fn document() -> Vec<u8> {
        let mut doc = b"\x89\x00\x00\x50".to_vec();
        doc.extend_from_slice(&[0x11; 16]);
        doc.push(0x50);
        doc.extend_from_slice(&[0; 16]);
        doc.extend_from_slice(
            b"\x00\x84\x82\x01\x00\x82\x02\x01\x82\x03\x00\x82\x04\x02\x80\x81\x87\x50",
        );
        doc.extend_from_slice(&[0x22; 16]);
        doc.extend_from_slice(
            b"\x02\x6awifi-iface\x03\xf6\x01\x82\x83\x63key\x02\xf5\x83\x64path\x00\x79\x01\x04",
        );
        doc.extend_from_slice(&[b'a'; 260]);
        doc.push(0x80);
        doc
    }

    #[test]
    fn assembles_and_authors_no_write_from_paged_inventory() {
        let caps = caps();
        let doc = document();
        let id = [0x33; 16];
        for corrupt in [false, true] {
            let mut reads = 0;
            let mut closed = false;
            let mut exchange = |request: &[u8]| {
                assert!(validate_request(request));
                assert_eq!(&request[2..18], &id);
                Ok(match request[0] {
                    SNAP_OPEN => {
                        let mut result = (doc.len() as u32).to_be_bytes().to_vec();
                        result.extend_from_slice(&Sha256::digest(&doc));
                        result
                    }
                    SNAP_READ => {
                        let offset =
                            u32::from_be_bytes(request[18..22].try_into().unwrap()) as usize;
                        assert_eq!(offset, reads * READ_PAGE);
                        reads += 1;
                        let mut result = request[18..22].to_vec();
                        result.extend_from_slice(&doc[offset..(offset + READ_PAGE).min(doc.len())]);
                        if corrupt {
                            result[4] ^= 1;
                        }
                        result
                    }
                    SNAP_CLOSE => {
                        closed = true;
                        Vec::new()
                    }
                    _ => panic!("unexpected operation"),
                })
            };
            let result = collect_snapshot(&mut exchange, &caps, id, ZERO, 0);
            assert_eq!(reads, 2);
            assert!(closed);
            if corrupt {
                assert_eq!(
                    result.err().unwrap().to_string(),
                    "OMCI snapshot digest mismatch"
                );
            } else {
                let inventory = result.unwrap();
                assert!(inventory.packages[0] == PackageState::Absent);
                assert!(inventory.packages[3] == PackageState::Unreadable);
                assert_eq!(inventory.objects[0].kind, "wifi-iface");
                assert!(matches!(
                    inventory.objects[0].fields[0].1,
                    FieldValue::SecretPresent(true)
                ));
            }
        }
    }

    #[test]
    fn rejects_noncanonical_schema_and_invalid_reply_windows() {
        let caps = caps();
        let mut doc = document();
        doc.splice(1..2, [0x18, 1]);
        assert!(Inventory::decode(&doc, &caps).is_err());
        let mut doc = document();
        doc.push(0);
        assert!(Inventory::decode(&doc, &caps).is_err());
        let page = [0; 256];
        assert_eq!(response_body(SNAP_READ, &page).unwrap().len(), 254);
        assert!(response_body(SNAP_READ, &page[..6]).is_err());
        assert!(response_body(SNAP_CLOSE, &[1, 5, 0]).is_err());
    }

    #[test]
    fn v0_golden_vectors_and_old_format_rejection() {
        assert!(validate_request(&[CAPS, 0]));
        assert!(!validate_request(&[CAPS, 1]));
        let reply = [0, 0, 10, 6, 2, 0, 0, 0, 5, 0, 0];
        let status = Status::decode(response_body(TX_STATUS, &reply).unwrap()).unwrap();
        assert_eq!(status.state, State::Stopped);
        assert_eq!(status.reason, Reason::CommitFailed);
        assert_eq!(status.effect, Effect::Unknown);
        assert_eq!(status.received, 5);
        assert!(response_body(TX_STATUS, &reply[..10]).is_err());
        assert_eq!(
            locator_id(1, "device", 0, "fttr_b_cs63tb33"),
            [
                0x64, 0xdb, 0x04, 0x4c, 0x7e, 0x9a, 0xff, 0x9a, 0xce, 0x08, 0xda, 0xd4, 0xa4, 0x42,
                0xa8, 0x4d
            ]
        );
    }
}
