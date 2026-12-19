// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Inputs that are never sent but are hashed, signed, keyed or expanded: the signature content
//! (format 3.4), the content a new device signs (format 8.2), the short code context (format
//! 8.6), the label of an expansion and the key context (format 10.1, 10.2), the binder input
//! (format 10.3), the input of a reference hash (format 10.4) and the information of an owner
//! request (format 11.3).
//!
//! Each is written into a [`Sink`], which may be a hash, so that no input has to be held whole.

use super::common::Group;
use super::error::{EncodeError, EncodeProblem, Place};
use super::frame::write_suite;
use super::kinds::{Exchange, MessageKind};
use super::list::{Element, LengthWidth, write_opaque_list};
use super::numbers::{MIN_LABEL_LENGTH, NO_SUITE, ONE_BYTE_LIST_CEILING, TWO_BYTE_LIST_CEILING};
use super::suite::CipherSuite;
use super::writer::{Counter, Sink, put_fixed, put_u8, put_u16, put_u32};

/// A label of the bus (format A.5): one of the constants of [`label`], each with its prefix
/// "CPB ". No other value of the type can be made, so no input is written with a label the
/// format does not have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label(&'static [u8]);

impl Label {
    /// The bytes of the label, its prefix included.
    #[must_use]
    pub const fn bytes(self) -> &'static [u8] {
        self.0
    }
}

/// The labels of the bus (format A.5), each with its prefix "CPB ".
pub mod label {
    use super::Label;

    /// `ExpandWithLabel` of the packet key (format 10.2).
    pub const PACKET_KEY: Label = Label(b"CPB packet key");
    /// `ExpandWithLabel` of the packet IV (format 10.2).
    pub const PACKET_IV: Label = Label(b"CPB packet iv");
    /// `ExpandWithLabel` of the key pointer (format 10.2).
    pub const KEY_POINTER: Label = Label(b"CPB key pointer");
    /// `BinderInput` (format 10.3).
    pub const BINDER: Label = Label(b"CPB binder");
    /// `OwnerRequestInfo` (format 11.3).
    pub const OWNER_REQUEST: Label = Label(b"CPB owner request");
    /// `ShortCodeContext` (format 8.6).
    pub const SHORT_CODE: Label = Label(b"CPB short code");
    /// `RefHash` of `request_ref` (format 11.3, 11.4).
    pub const REQUEST_REFERENCE: Label = Label(b"CPB request reference");
    /// HPKE Export of the host response (format 11.4).
    pub const HOST_RESPONSE: Label = Label(b"CPB host response");
    /// `ExpandWithLabel` of the response key (format 11.4).
    pub const RESPONSE_KEY: Label = Label(b"CPB response key");
    /// `ExpandWithLabel` of the response nonce (format 11.4).
    pub const RESPONSE_NONCE: Label = Label(b"CPB response nonce");
    /// `RefHash` of a key reference (format 10.4).
    pub const KEY_REFERENCE: Label = Label(b"CPB key reference");
    /// `RefHash` of a session reference (format 10.4).
    pub const SESSION_REFERENCE: Label = Label(b"CPB session reference");
    /// `RefHash` of a code number (format 10.4).
    pub const CODE_NUMBER: Label = Label(b"CPB code number");
    /// `RefHash` of a display name hash (format 10.4).
    pub const DISPLAY_NAME: Label = Label(b"CPB display name");
    /// `RefHash` of a group name hash (format 10.4).
    pub const GROUP_NAME: Label = Label(b"CPB group name");
    /// `RefHash` of a group state hash (format 10.4).
    pub const GROUP_STATE: Label = Label(b"CPB group state");
    /// `RefHash` of a group state certificate hash (format 10.4).
    pub const GROUP_STATE_CERTIFICATE: Label = Label(b"CPB group state certificate");
    /// `RefHash` of a next owner key hash (format 10.4).
    pub const NEXT_OWNER_KEY: Label = Label(b"CPB next owner key");
    /// `RefHash` of the `encapsulation` field that carried one side's secret (format 10.2, 10.4).
    pub const ENCAPSULATION_REFERENCE: Label = Label(b"CPB encapsulation reference");

    /// Every label: those of format A.5 in its order, then the reference of an encapsulation in
    /// the key context (format 10.2).
    pub const ALL: &[Label] = &[
        PACKET_KEY,
        PACKET_IV,
        KEY_POINTER,
        BINDER,
        OWNER_REQUEST,
        SHORT_CODE,
        REQUEST_REFERENCE,
        HOST_RESPONSE,
        RESPONSE_KEY,
        RESPONSE_NONCE,
        KEY_REFERENCE,
        SESSION_REFERENCE,
        CODE_NUMBER,
        DISPLAY_NAME,
        GROUP_NAME,
        GROUP_STATE,
        GROUP_STATE_CERTIFICATE,
        NEXT_OWNER_KEY,
        ENCAPSULATION_REFERENCE,
    ];
}

const LABEL: Place = Place::new("label", "label", "10.1");

fn write_label<S: Sink + ?Sized>(sink: &mut S, label: Label) -> Result<(), EncodeError> {
    write_opaque_list(sink, label.bytes(), LengthWidth::One, MIN_LABEL_LENGTH, ONE_BYTE_LIST_CEILING, LABEL)
}

/// The start of `SignatureContent` (format 3.4): the cipher suite and the Group in which a
/// message is signed. The signer and the verifier write it, then the to-be-signed bytes of the
/// message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureContentPrefix<'a> {
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `group`.
    pub group: Group<'a>,
}

impl SignatureContentPrefix<'_> {
    /// Writes the prefix.
    ///
    /// # Errors
    ///
    /// A field of `group` has the wrong length, or the sink is full.
    pub fn write<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        write_suite(sink, self.cipher_suite)?;
        self.group.write(self.cipher_suite, sink)
    }
}

const NEW_DEVICE_KIND: Place = Place::new("NewDeviceContent", "code_kind", "8.2");
const NO_SUITE_PLACE: Place = Place::new("NewDeviceContent", "no_suite", "8.2");

/// The start of `NewDeviceContentNamed` (format 8.2): what a bootstrapping code issued by the
/// host names of the group. The to-be-signed bytes of the new device announcement follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewDeviceContentNamed<'a> {
    /// `code_kind`: `bootstrapping_code` or `bootstrapping_code_named_device`.
    pub code_kind: MessageKind,
    /// `cipher_suite` of the code.
    pub cipher_suite: CipherSuite,
    /// `group` of the code.
    pub group: Group<'a>,
}

impl NewDeviceContentNamed<'_> {
    /// Writes the prefix.
    ///
    /// # Errors
    ///
    /// `code_kind` is not a kind of code issued by the host, a field of `group` has the wrong
    /// length, or the sink is full.
    pub fn write<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        if !matches!(self.code_kind, MessageKind::BootstrappingCode | MessageKind::BootstrappingCodeNamedDevice) {
            return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, NEW_DEVICE_KIND));
        }
        put_u16(sink, NO_SUITE, NO_SUITE_PLACE)?;
        put_u8(sink, self.code_kind.value(), NEW_DEVICE_KIND)?;
        write_suite(sink, self.cipher_suite)?;
        self.group.write(self.cipher_suite, sink)
    }
}

/// The start of `NewDeviceContentUnnamed` (format 8.2, 8.6): a code issued by the new device, or
/// a short bootstrapping code, which names no group. The to-be-signed bytes follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewDeviceContentUnnamed {
    /// `code_kind`: `bootstrapping_code_from_device` or `short_code_announcement`.
    pub code_kind: MessageKind,
}

impl NewDeviceContentUnnamed {
    /// Writes the prefix.
    ///
    /// # Errors
    ///
    /// `code_kind` is not a kind of code that names no group, or the sink is full.
    pub fn write<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        if !matches!(self.code_kind, MessageKind::BootstrappingCodeFromDevice | MessageKind::ShortCodeAnnouncement) {
            return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, NEW_DEVICE_KIND));
        }
        put_u16(sink, NO_SUITE, NO_SUITE_PLACE)?;
        put_u8(sink, self.code_kind.value(), NEW_DEVICE_KIND)
    }
}

/// `ShortCodeContext` (format 8.6): the transcript context of SPAKE2+ and `ID_ALG` of SESPAKE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortCodeContext<'a> {
    /// `cipher_suite` of the host's group.
    pub cipher_suite: CipherSuite,
    /// `group` of the host announcement.
    pub group: Group<'a>,
}

const SHORT_CODE_SUITE: Place = Place::new("ShortCodeContext", "cipher_suite", "8.6");

impl ShortCodeContext<'_> {
    /// Writes the context.
    ///
    /// # Errors
    ///
    /// A field of `group` has the wrong length, or the sink is full.
    pub fn write<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        // A suite without the short bootstrapping code has no context for it (format 8.6).
        if self.cipher_suite.lengths().short_code_digits.is_none() {
            return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, SHORT_CODE_SUITE));
        }
        write_label(sink, label::SHORT_CODE)?;
        write_suite(sink, self.cipher_suite)?;
        self.group.write(self.cipher_suite, sink)
    }
}

const KEY_CONTEXT_EXCHANGE: Place = Place::new("KeyContext", "exchange", "10.2");
const KEY_CONTEXT_SENDER: Place = Place::new("KeyContext", "sender", "10.2");
const KEY_CONTEXT_SENDER_SESSION: Place = Place::new("KeyContext", "sender_session", "10.2");
const KEY_CONTEXT_SENDER_BOOT: Place = Place::new("KeyContext", "sender_boot_count", "10.2");
const KEY_CONTEXT_SENDER_ENCAPSULATION: Place = Place::new("KeyContext", "sender_encapsulation", "10.2");
const KEY_CONTEXT_RECEIVER: Place = Place::new("KeyContext", "receiver", "10.2");
const KEY_CONTEXT_RECEIVER_SESSION: Place = Place::new("KeyContext", "receiver_session", "10.2");
const KEY_CONTEXT_RECEIVER_BOOT: Place = Place::new("KeyContext", "receiver_boot_count", "10.2");
const KEY_CONTEXT_RECEIVER_ENCAPSULATION: Place = Place::new("KeyContext", "receiver_encapsulation", "10.2");

/// `KeyContext` (format 10.2): everything that names one direction of an exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyContext<'a> {
    /// `exchange`.
    pub exchange: Exchange,
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `group`.
    pub group: Group<'a>,
    /// `sender`: key reference, Nh bytes.
    pub sender: &'a [u8],
    /// `sender_session`: session reference, Nh bytes.
    pub sender_session: &'a [u8],
    /// `sender_boot_count`.
    pub sender_boot_count: u32,
    /// `sender_encapsulation`: reference to the encapsulation by which the sender passed its
    /// secret to the receiver's session, Nh bytes.
    pub sender_encapsulation: &'a [u8],
    /// `receiver`: key reference, Nh bytes.
    pub receiver: &'a [u8],
    /// `receiver_session`: session reference, Nh bytes.
    pub receiver_session: &'a [u8],
    /// `receiver_boot_count`.
    pub receiver_boot_count: u32,
    /// `receiver_encapsulation`: reference to the encapsulation by which the receiver passed its
    /// secret to the sender's session, Nh bytes.
    pub receiver_encapsulation: &'a [u8],
}

impl KeyContext<'_> {
    /// Writes the key context.
    ///
    /// # Errors
    ///
    /// A field has the wrong length, or the sink is full.
    pub fn write<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        let hash = self.cipher_suite.lengths().hash;
        put_u8(sink, self.exchange.value(), KEY_CONTEXT_EXCHANGE)?;
        write_suite(sink, self.cipher_suite)?;
        self.group.write(self.cipher_suite, sink)?;
        put_fixed(sink, self.sender, hash, KEY_CONTEXT_SENDER)?;
        put_fixed(sink, self.sender_session, hash, KEY_CONTEXT_SENDER_SESSION)?;
        put_u32(sink, self.sender_boot_count, KEY_CONTEXT_SENDER_BOOT)?;
        put_fixed(sink, self.sender_encapsulation, hash, KEY_CONTEXT_SENDER_ENCAPSULATION)?;
        put_fixed(sink, self.receiver, hash, KEY_CONTEXT_RECEIVER)?;
        put_fixed(sink, self.receiver_session, hash, KEY_CONTEXT_RECEIVER_SESSION)?;
        put_u32(sink, self.receiver_boot_count, KEY_CONTEXT_RECEIVER_BOOT)?;
        put_fixed(sink, self.receiver_encapsulation, hash, KEY_CONTEXT_RECEIVER_ENCAPSULATION)
    }
}

/// The context of an expansion with a label (format 10.1, 10.2, 11.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfContext<'a> {
    /// The empty context of the response key and nonce (format 11.4).
    Empty,
    /// The key context of a packet key, IV or key pointer (format 10.2).
    Key(KeyContext<'a>),
    /// A context already held as bytes (format 10.1: `opaque context<0..2^16-1>`).
    Bytes(&'a [u8]),
}

const KDF_LENGTH: Place = Place::new("KDFLabel", "length", "10.1");
const KDF_CONTEXT: Place = Place::new("KDFLabel", "context", "10.1");

/// `KDFLabel` (format 10.1): the info of `HKDF-Expand` in `ExpandWithLabel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfLabel<'a> {
    /// `length` of the output, in bytes.
    pub length: u16,
    /// `label`, with its prefix "CPB " (one of [`label`]).
    pub label: Label,
    /// `context`.
    pub context: KdfContext<'a>,
}

impl KdfLabel<'_> {
    /// Writes the label.
    ///
    /// # Errors
    ///
    /// The label is empty or too long, the context is longer than `2^16-1` bytes or has a field
    /// of the wrong length, or the sink is full.
    pub fn write<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        put_u16(sink, self.length, KDF_LENGTH)?;
        write_label(sink, self.label)?;
        match self.context {
            KdfContext::Empty => put_u16(sink, 0, KDF_CONTEXT),
            KdfContext::Key(context) => {
                let mut counter = Counter::new();
                context.write(&mut counter)?;
                let length = u16::try_from(counter.total())
                    .ok()
                    .filter(|length| usize::from(*length) <= TWO_BYTE_LIST_CEILING)
                    .ok_or(EncodeError::new(EncodeProblem::TooLong, KDF_CONTEXT))?;
                put_u16(sink, length, KDF_CONTEXT)?;
                context.write(sink)
            }
            KdfContext::Bytes(context) => {
                write_opaque_list(sink, context, LengthWidth::Two, 0, TWO_BYTE_LIST_CEILING, KDF_CONTEXT)
            }
        }
    }
}

const BINDER_DEVICE_KEY: Place = Place::new("BinderInput", "device_key", "10.3");
const BINDER_SESSION_KEY: Place = Place::new("BinderInput", "session_key", "10.3");
const BINDER_BOOT_COUNT: Place = Place::new("BinderInput", "boot_count", "10.3");

/// `BinderInput` (format 10.3): what the binder of a new device announcement covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinderInput<'a> {
    /// `device_key`, Nkd bytes.
    pub device_key: &'a [u8],
    /// `session_key`, Nks bytes.
    pub session_key: &'a [u8],
    /// `boot_count`.
    pub boot_count: u32,
}

impl BinderInput<'_> {
    /// Writes the input, with the lengths of `suite`.
    ///
    /// # Errors
    ///
    /// A key has the wrong length, or the sink is full.
    pub fn write<S: Sink + ?Sized>(&self, suite: CipherSuite, sink: &mut S) -> Result<(), EncodeError> {
        let lengths = suite.lengths();
        write_label(sink, label::BINDER)?;
        put_fixed(sink, self.device_key, lengths.device_key, BINDER_DEVICE_KEY)?;
        put_fixed(sink, self.session_key, lengths.session_key, BINDER_SESSION_KEY)?;
        put_u32(sink, self.boot_count, BINDER_BOOT_COUNT)
    }
}

const REF_VALUE: Place = Place::new("RefHashInput", "value", "10.4");

/// `RefHashInput` (format 10.4): the input of `RefHash(label, value)`.
#[derive(Clone, Copy, Debug)]
pub struct RefHashInput<'a> {
    /// `label`, one of the `RefHash` labels of [`label`].
    pub label: Label,
    /// `value`.
    pub value: RefHashValue<'a>,
}

/// The value of a reference hash: bytes at hand, or a value written by a function, such as
/// the to-be-signed bytes of a message or a `NextOwnerKey`.
#[derive(Clone, Copy)]
pub enum RefHashValue<'a> {
    /// The bytes themselves.
    Bytes(&'a [u8]),
    /// Bytes that a function writes; it is called twice, once to count them.
    Written(&'a dyn Fn(&mut dyn Sink) -> Result<(), EncodeError>),
}

impl core::fmt::Debug for RefHashValue<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Bytes(bytes) => formatter.debug_tuple("Bytes").field(bytes).finish(),
            Self::Written(_) => formatter.write_str("Written"),
        }
    }
}

impl RefHashInput<'_> {
    /// Writes the input.
    ///
    /// # Errors
    ///
    /// The label is empty or too long, the value is longer than `2^32-1` bytes, or the sink is
    /// full.
    pub fn write<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        write_label(sink, self.label)?;
        match self.value {
            RefHashValue::Bytes(bytes) => write_opaque_list(sink, bytes, LengthWidth::Four, 0, usize::MAX, REF_VALUE),
            RefHashValue::Written(write) => {
                let mut counter = Counter::new();
                write(&mut counter)?;
                let length =
                    u32::try_from(counter.total()).map_err(|_| EncodeError::new(EncodeProblem::TooLong, REF_VALUE))?;
                put_u32(sink, length, REF_VALUE)?;
                let mut forward = CountingSink { sink, total: 0 };
                write(&mut forward)?;
                // A function that writes another number of bytes the second time would leave a
                // length that does not match its value.
                if forward.total == counter.total() {
                    Ok(())
                } else {
                    Err(EncodeError::new(EncodeProblem::FieldLength, REF_VALUE))
                }
            }
        }
    }
}

/// Passes `dyn Sink` writes through to a sink of any type, and counts their bytes.
struct CountingSink<'s, S: Sink + ?Sized> {
    sink: &'s mut S,
    total: usize,
}

impl<S: Sink + ?Sized> Sink for CountingSink<'_, S> {
    fn put(&mut self, bytes: &[u8], place: Place) -> Result<(), EncodeError> {
        self.total = self.total.checked_add(bytes.len()).ok_or(EncodeError::new(EncodeProblem::TooLong, place))?;
        self.sink.put(bytes, place)
    }
}

const INFO_RECIPIENT: Place = Place::new("OwnerRequestInfo", "recipient", "11.3");
const INFO_SESSION: Place = Place::new("OwnerRequestInfo", "recipient_session", "11.3");

/// `OwnerRequestInfo` (format 11.3): the HPKE info of an owner request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerRequestInfo<'a> {
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `group`: of the epoch the recipient holds.
    pub group: Group<'a>,
    /// `recipient`, Nh bytes.
    pub recipient: &'a [u8],
    /// `recipient_session`, Nh bytes.
    pub recipient_session: &'a [u8],
}

impl OwnerRequestInfo<'_> {
    /// Writes the info.
    ///
    /// # Errors
    ///
    /// A field has the wrong length, or the sink is full.
    pub fn write<S: Sink + ?Sized>(&self, sink: &mut S) -> Result<(), EncodeError> {
        let hash = self.cipher_suite.lengths().hash;
        write_label(sink, label::OWNER_REQUEST)?;
        write_suite(sink, self.cipher_suite)?;
        self.group.write(self.cipher_suite, sink)?;
        put_fixed(sink, self.recipient, hash, INFO_RECIPIENT)?;
        put_fixed(sink, self.recipient_session, hash, INFO_SESSION)
    }
}
