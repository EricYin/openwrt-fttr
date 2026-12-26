//! ITU-T G.984.3 GPON PLOAM (Physical Layer OAM) protocol definitions and frame codec.
//!
//! References:
//! - ITU-T G.984.3 (01/2014) + Amd.2 (11/2025)
//!   <https://www.itu.int/rec/T-REC-G.984.3-202511-I!Amd2/en>
//!   - §5.5.3–§5.5.5: ONU-ID, default Alloc-ID, and extra business Alloc-ID lifecycle
//!   - §9.2.1–§9.2.2: 13-byte PLOAM frame format and CRC-8 (`x^8 + x^2 + x + 1`, `0x07`)
//!   - §9.2.3 (Table 9-2): Downstream PLOAMd message formats
//!   - §9.2.4 (Table 9-3): Upstream PLOAMu message formats
//!   - §10.2.5.1 / Annex A.7.1: ONU activation state machine (O1..O7) and ACK matching

pub use fttr_api::RegistrationState as OnuState;

/// Broadcast ONU-ID used by GPON downstream PLOAMd messages (G.984.3 §9.2.1).
pub const PLOAM_BROADCAST_ONU_ID: u8 = 0xFF;

/// Broadcast ONU-ID used by GSPON 2.5G symmetric discovery announcements.
pub const PLOAM_SYMMETRIC_BROADCAST_ONU_ID: u8 = 0xFE;

// ---------------------------------------------------------------------------
// ITU-T G.984.3 §9.2.3 (Table 9-2): Downstream PLOAMd Message IDs
// ---------------------------------------------------------------------------

/// `Upstream_Overhead` (G.984.3 §9.2.3.1).
pub const PLOAM_UPSTREAM_OVERHEAD: u8 = 0x01;
/// `Assign_ONU-ID` (G.984.3 §9.2.3.3).
pub const PLOAM_ASSIGN_ONU_ID: u8 = 0x03;
/// `Ranging_Time` / Equalization Delay (G.984.3 §9.2.3.4).
pub const PLOAM_ASSIGN_DELAY: u8 = 0x04;
/// `Deactivate_ONU-ID` (G.984.3 §9.2.3.5).
pub const PLOAM_DEACTIVATE_ONU_ID: u8 = 0x05;
/// `Disable_Serial_Number` (G.984.3 §9.2.3.6).
pub const PLOAM_DISABLE_SERIAL_NUMBER: u8 = 0x06;
/// `Encrypted_Port-ID` (G.984.3 §9.2.3.8).
pub const PLOAM_ENCRYPTED_PORT_ID: u8 = 0x08;
/// `Request_Password` (G.984.3 §9.2.3.9).
pub const PLOAM_REQUEST_PASSWORD: u8 = 0x09;
/// `Assign_Alloc-ID` (G.984.3 §9.2.3.10): assigns or deallocates a 12-bit Alloc-ID.
pub const PLOAM_ASSIGN_ALLOC_ID: u8 = 0x0A;
/// `POPUP` (G.984.3 §9.2.3.12): directs an ONU out of O6 (POPUP) state.
pub const PLOAM_POPUP: u8 = 0x0C;
/// `Configure_Port-ID` (G.984.3 §9.2.3.14): activates or deactivates the OMCC GEM Port-ID.
pub const PLOAM_CONFIGURE_PORT_ID: u8 = 0x0E;
/// `BER_Interval` (G.984.3 §9.2.3.18): sets the BIP accumulation interval.
pub const PLOAM_BER_INTERVAL: u8 = 0x12;
/// `Extended_Burst_Length` (G.984.3 §9.2.3.20): advertises pre-assigned / ranged preamble extensions.
pub const PLOAM_EXTENDED_BURST_LENGTH: u8 = 0x14;

/// `Assign_Alloc-ID` Alloc-ID Type for GEM payload (G.984.3 §9.2.3.10).
pub const ALLOC_ID_TYPE_GEM_PAYLOAD: u8 = 0x01;
/// `Assign_Alloc-ID` Alloc-ID Type for deallocation (G.984.3 §9.2.3.10).
pub const ALLOC_ID_TYPE_DEALLOCATE: u8 = 0xFF;

// ---------------------------------------------------------------------------
// ITU-T G.984.3 §9.2.4 (Table 9-3): Upstream PLOAMu Message IDs
// ---------------------------------------------------------------------------

/// `Serial_Number_ONU` (G.984.3 §9.2.4.1).
pub const PLOAM_UPSTREAM_SERIAL_NUMBER: u8 = 0x01;
/// `Password` (G.984.3 §9.2.4.2).
pub const PLOAM_UPSTREAM_PASSWORD: u8 = 0x02;
/// `Dying_Gasp` (G.984.3 §9.2.4.3).
pub const PLOAM_UPSTREAM_DYING_GASP: u8 = 0x03;
/// `No_Message` (G.984.3 §9.2.4.4).
pub const PLOAM_UPSTREAM_NO_MESSAGE: u8 = 0x04;
/// `Acknowledge` (G.984.3 §9.2.4.9): confirms receipt of a downstream PLOAMd message.
pub const PLOAM_UPSTREAM_ACK: u8 = 0x09;

#[derive(Debug, Clone, PartialEq)]
pub struct GponOnu {
    pub onu_id: u8,
    pub vendor_id: [u8; 4],
    pub serial_number: [u8; 4],
    pub state: OnuState,
    pub eq_delay: Option<u32>,
    pub pon_mode: Option<String>,
    pub upstream_phy_rate_gbps: Option<f32>,
    pub model: String,
    pub firmware_version: String,
    pub hardware_version: String,
}

impl GponOnu {
    pub fn new(onu_id: u8, vendor_id: [u8; 4], serial_number: [u8; 4]) -> Self {
        // Equipment identity and versions require ONU OMCI responses.
        let model = "Unknown".to_string();
        let hardware_version = "Unknown".to_string();
        let firmware_version = "Unknown".to_string();

        Self {
            onu_id,
            vendor_id,
            serial_number,
            state: OnuState::O1Initial,
            eq_delay: None,
            pon_mode: None,
            upstream_phy_rate_gbps: None,
            model,
            firmware_version,
            hardware_version,
        }
    }

    pub fn vendor_str(&self) -> String {
        String::from_utf8_lossy(&self.vendor_id).to_string()
    }

    pub fn sn_hex(&self) -> String {
        format!(
            "{:02X}{:02X}{:02X}{:02X}",
            self.serial_number[0],
            self.serial_number[1],
            self.serial_number[2],
            self.serial_number[3]
        )
    }

    pub fn full_sn_str(&self) -> String {
        format!("{}{}", self.vendor_str(), self.sn_hex())
    }
}

/// Standard 13-byte ITU-T G.984.3 PLOAM message format (§9.2.1):
/// - Byte 0: ONU-ID (`0x00..=0xFD` unicast, `0xFE` GSPON symmetric broadcast, `0xFF` GPON broadcast)
/// - Byte 1: Message ID (Table 9-2 downstream / Table 9-3 upstream)
/// - Bytes 2..12: 10-byte message-specific payload
/// - Byte 12: CRC-8 over bytes `0..12` using generator `x^8 + x^2 + x + 1` (`0x07`)
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PloamFrame {
    pub onu_id: u8,
    pub message_id: u8,
    pub payload: [u8; 10],
    pub crc: u8,
}

impl PloamFrame {
    pub fn new(onu_id: u8, message_id: u8, payload: [u8; 10]) -> Self {
        let mut frame = Self {
            onu_id,
            message_id,
            payload,
            crc: 0,
        };
        frame.crc = frame.compute_crc8();
        frame
    }

    /// Computes G.984.3 §9.2.2 CRC-8 (`x^8 + x^2 + x + 1`, polynomial `0x07`, init `0x00`).
    pub fn compute_crc8(&self) -> u8 {
        let mut crc = 0u8;
        let bytes = [
            self.onu_id,
            self.message_id,
            self.payload[0],
            self.payload[1],
            self.payload[2],
            self.payload[3],
            self.payload[4],
            self.payload[5],
            self.payload[6],
            self.payload[7],
            self.payload[8],
            self.payload[9],
        ];

        for &b in &bytes {
            crc ^= b;
            for _ in 0..8 {
                if (crc & 0x80) != 0 {
                    crc = (crc << 1) ^ 0x07;
                } else {
                    crc <<= 1;
                }
            }
        }
        crc
    }

    pub fn to_bytes(&self) -> [u8; 13] {
        let mut out = [0u8; 13];
        out[0] = self.onu_id;
        out[1] = self.message_id;
        out[2..12].copy_from_slice(&self.payload);
        out[12] = self.crc;
        out
    }

    /// Returns the 12-byte body without CRC-8 (for OLT MAC hardware that appends CRC-8).
    pub fn to_bytes_without_crc(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0] = self.onu_id;
        out[1] = self.message_id;
        out[2..12].copy_from_slice(&self.payload);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 13 {
            return None;
        }
        let mut payload = [0; 10];
        payload.copy_from_slice(&bytes[2..12]);
        let frame = Self::new(bytes[0], bytes[1], payload);
        if frame.crc == bytes[12] {
            Some(frame)
        } else {
            None
        }
    }

    /// ITU-T G.984.3 §9.2.3.3 `Assign_ONU-ID` (`0x03`, broadcast `0xFF`).
    /// - `payload[0]`: assigned ONU-ID
    /// - `payload[1..5]`: 4-byte ASCII vendor ID
    /// - `payload[5..9]`: 4-byte vendor-specific serial number
    pub fn assign_onu_id(onu_id: u8, vendor: [u8; 4], sn: [u8; 4]) -> Self {
        let mut payload = [0u8; 10];
        payload[0] = onu_id;
        payload[1..5].copy_from_slice(&vendor);
        payload[5..9].copy_from_slice(&sn);
        Self::new(PLOAM_BROADCAST_ONU_ID, PLOAM_ASSIGN_ONU_ID, payload)
    }

    /// ITU-T G.984.3 §9.2.3.4 `Ranging_Time` (`0x04`): transitions an ONU from O4 to O5.
    /// - `payload[0]`: `0x00` (main path, absolute equalization delay)
    /// - `payload[1..5]`: 32-bit big-endian EqD in bit periods
    pub fn assign_delay(onu_id: u8, delay_bits: u32) -> Self {
        let mut payload = [0u8; 10];
        payload[0] = 0;
        payload[1..5].copy_from_slice(&delay_bits.to_be_bytes());
        Self::new(onu_id, PLOAM_ASSIGN_DELAY, payload)
    }

    /// ITU-T G.984.3 §9.2.3.5 `Deactivate_ONU-ID` (`0x05`).
    pub fn deactivate_onu_id(onu_id: u8) -> Self {
        Self::new(onu_id, PLOAM_DEACTIVATE_ONU_ID, [0; 10])
    }

    /// ITU-T G.984.3 §9.2.3.9 `Request_Password` (`0x09`).
    pub fn request_password(onu_id: u8) -> Self {
        Self::new(onu_id, PLOAM_REQUEST_PASSWORD, [0; 10])
    }

    /// ITU-T G.984.3 §9.2.3.10 `Assign_Alloc-ID` (`0x0A`).
    ///
    /// Establishes or removes a 12-bit Alloc-ID on the ONU before OMCI ME 262
    /// (`T-CONT`) binds it (G.984.3 §5.5.3–§5.5.5; G.988 §9.2.2):
    /// - `payload[0]`: `Alloc-ID[11:4]`
    /// - `payload[1]`: `Alloc-ID[3:0] << 4`
    /// - `payload[2]`: `0x01` (GEM payload) when `enable == true`, `0xFF` (deallocate) otherwise
    pub fn assign_alloc_id(onu_id: u8, alloc_id: u16, enable: bool) -> Self {
        let mut payload = [0u8; 10];
        payload[0] = ((alloc_id >> 4) & 0xff) as u8;
        payload[1] = ((alloc_id & 0x0f) << 4) as u8;
        payload[2] = if enable {
            ALLOC_ID_TYPE_GEM_PAYLOAD
        } else {
            ALLOC_ID_TYPE_DEALLOCATE
        };
        Self::new(onu_id, PLOAM_ASSIGN_ALLOC_ID, payload)
    }

    /// Compatibility alias for [`Self::assign_alloc_id`] (`0x0A`).
    #[inline]
    pub fn gpon_assign_alloc_id(onu_id: u8, alloc_id: u16, enable: bool) -> Self {
        Self::assign_alloc_id(onu_id, alloc_id, enable)
    }

    /// ITU-T G.984.3 §9.2.3.12 `POPUP` (`0x0C`).
    pub fn popup(onu_id: u8) -> Self {
        Self::new(onu_id, PLOAM_POPUP, [0; 10])
    }

    /// ITU-T G.984.3 §9.2.3.14 `Configure_Port-ID` (`0x0E`).
    ///
    /// Activates or deactivates the 12-bit OMCC GEM Port-ID:
    /// - `payload[0]`: bit 0 = Activate (`1`) / Deactivate (`0`)
    /// - `payload[1]`: `Port-ID[11:4]`
    /// - `payload[2]`: `Port-ID[3:0] << 4`
    pub fn configure_port_id(onu_id: u8, port_id: u16, activate: bool) -> Self {
        let mut payload = [0u8; 10];
        payload[0] = u8::from(activate);
        payload[1] = ((port_id >> 4) & 0xff) as u8;
        payload[2] = ((port_id & 0x0f) << 4) as u8;
        Self::new(onu_id, PLOAM_CONFIGURE_PORT_ID, payload)
    }

    /// ITU-T G.984.3 §9.2.3.14 `Configure_Port-ID` (`0x0E`) activating the
    /// default OMCC GEM Port-ID (`Port-ID == ONU-ID`).
    ///
    /// Wire-identical to the historical misnamed `assign_alloc_id(onu_id)`.
    #[inline]
    pub fn configure_omcc_port_id(onu_id: u8) -> Self {
        Self::configure_port_id(onu_id, u16::from(onu_id), true)
    }

    /// ITU-T G.984.3 §9.2.3.18 `BER_Interval` (`0x12`).
    /// - `payload[0..4]`: 32-bit big-endian BIP accumulation interval in downstream frames
    pub fn ber_interval(onu_id: u8, interval: u32) -> Self {
        let mut payload = [0u8; 10];
        payload[0..4].copy_from_slice(&interval.to_be_bytes());
        Self::new(onu_id, PLOAM_BER_INTERVAL, payload)
    }
}

/// Parsed ITU-T G.984.3 §9.2.4.9 upstream `Acknowledge` (`0x09`) PLOAMu message.
///
/// Per G.984.3 §9.2.4.9, bytes 2..12 of an upstream `Acknowledge` frame contain:
/// - `payload[0]` (`acknowledged_message_id`): message ID of the acknowledged downstream PLOAMd
/// - `payload[1..10]` (`echoed_downstream`): exact copy of bytes `0..9` of the acknowledged
///   downstream PLOAMd message (ONU-ID, Message-ID, and first 7 payload bytes).
///
/// Receiving an ACK proves the ONU received and parsed the specific control message;
/// it does not independently prove OMCI or GEM data-plane forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PloamAck {
    pub onu_id: u8,
    pub acknowledged_message_id: u8,
    pub echoed_downstream: [u8; 9],
}

impl PloamAck {
    /// Parses a validated 13-byte upstream [`PloamFrame`] as a `0x09 Acknowledge`.
    pub fn from_frame(frame: &PloamFrame) -> Option<Self> {
        if frame.message_id != PLOAM_UPSTREAM_ACK {
            return None;
        }
        let mut echoed = [0u8; 9];
        echoed.copy_from_slice(&frame.payload[1..10]);
        Some(Self {
            onu_id: frame.onu_id,
            acknowledged_message_id: frame.payload[0],
            echoed_downstream: echoed,
        })
    }

    /// Parses a raw upstream PLOAMu byte buffer (at least 12 bytes: ONU-ID,
    /// Message-ID, and 10-byte payload; optional trailing CRC-8 is ignored by this
    /// helper, assuming hardware or [`PloamFrame::from_bytes`] validated CRC-8).
    pub fn from_raw_body(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 12 || bytes[1] != PLOAM_UPSTREAM_ACK {
            return None;
        }
        let mut echoed = [0u8; 9];
        echoed.copy_from_slice(&bytes[3..12]);
        Some(Self {
            onu_id: bytes[0],
            acknowledged_message_id: bytes[2],
            echoed_downstream: echoed,
        })
    }

    /// Parses a 12-byte upstream PLOAMu body (without CRC-8, as delivered by MAC FIFOs
    /// that verify and strip CRC-8 in hardware) as a `0x09 Acknowledge`.
    pub fn from_raw_12(bytes: &[u8; 12]) -> Option<Self> {
        Self::from_raw_body(bytes)
    }

    /// Returns `true` when this ACK echoes the exact ONU-ID, Message-ID, and first
    /// 9 bytes of `downstream` per G.984.3 §9.2.4.9.
    pub fn matches_downstream(&self, downstream: &PloamFrame) -> bool {
        let raw = downstream.to_bytes_without_crc();
        self.matches_raw_12(&raw)
    }

    /// Returns `true` when this ACK matches a 12-byte downstream PLOAMd message body.
    pub fn matches_raw_12(&self, downstream: &[u8; 12]) -> bool {
        self.onu_id == downstream[0]
            && self.acknowledged_message_id == downstream[1]
            && self.echoed_downstream == downstream[..9]
    }
}

#[cfg(test)]
mod state_tests {
    use super::OnuState;

    #[test]
    fn onu_state_wire_round_trip_uses_protocol_phase_names() {
        for (state, wire) in [
            (OnuState::O1Initial, "o1_initial"),
            (OnuState::O2Standby, "o2_standby"),
            (OnuState::O3SerialNumber, "o3_serial_number"),
            (OnuState::O4Ranging, "o4_ranging"),
            (OnuState::O5Operation, "o5_operation"),
            (OnuState::O6IntermittentLODS, "o6_intermittent_lods"),
            (OnuState::O7EmergencyStop, "o7_emergency_stop"),
        ] {
            let json = serde_json::to_value(state).unwrap();
            assert_eq!(json, wire);
            assert_eq!(serde_json::from_value::<OnuState>(json).unwrap(), state);
        }
    }
}

#[cfg(test)]
mod frame_tests {
    use super::*;

    #[test]
    fn assign_alloc_id_encodes_itu_g984_3_section_9_2_3_10() {
        let enable = PloamFrame::assign_alloc_id(0, 257, true);
        let bytes = enable.to_bytes();
        assert_eq!(bytes[0], 0x00);
        assert_eq!(bytes[1], PLOAM_ASSIGN_ALLOC_ID);
        assert_eq!(&bytes[2..5], &[0x10, 0x10, ALLOC_ID_TYPE_GEM_PAYLOAD]);
        assert_eq!(&bytes[5..12], &[0u8; 7]);
        assert!(PloamFrame::from_bytes(&bytes).is_some());
        assert_eq!(
            PloamFrame::gpon_assign_alloc_id(0, 257, true).to_bytes(),
            bytes
        );

        let disable = PloamFrame::assign_alloc_id(2, 273, false);
        let dbytes = disable.to_bytes();
        assert_eq!(dbytes[0], 0x02);
        assert_eq!(dbytes[1], PLOAM_ASSIGN_ALLOC_ID);
        assert_eq!(&dbytes[2..5], &[0x11, 0x10, ALLOC_ID_TYPE_DEALLOCATE]);
        assert!(PloamFrame::from_bytes(&dbytes).is_some());
    }

    #[test]
    fn configure_omcc_port_id_preserves_g984_3_section_9_2_3_14_and_legacy_wire() {
        let frame = PloamFrame::configure_omcc_port_id(1);
        let bytes = frame.to_bytes();
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[1], PLOAM_CONFIGURE_PORT_ID);
        assert_eq!(&bytes[2..5], &[0x01, 0x00, 0x10]);
        assert_eq!(&bytes[5..12], &[0u8; 7]);
        assert!(PloamFrame::from_bytes(&bytes).is_some());

        let high = PloamFrame::configure_port_id(7, 0x1ab, true);
        assert_eq!(&high.to_bytes()[..5], &[7, 0x0e, 0x01, 0x1a, 0xb0]);

        let deactivate = PloamFrame::configure_port_id(7, 0x1ab, false);
        assert_eq!(&deactivate.to_bytes()[..5], &[7, 0x0e, 0x00, 0x1a, 0xb0]);
    }

    #[test]
    fn popup_deactivate_and_ber_interval_encode_g984_3_layouts() {
        assert_eq!(
            PloamFrame::popup(3).to_bytes_without_crc(),
            [3, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            PloamFrame::deactivate_onu_id(4).to_bytes_without_crc(),
            [4, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            PloamFrame::ber_interval(5, 28_800_000).to_bytes_without_crc(),
            [5, 0x12, 0x01, 0xb7, 0x74, 0x00, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn upstream_ack_matches_exact_downstream_echo_per_g984_3_section_9_2_4_9() {
        // Real captured vector for ONU 1 Configure_Port-ID (0x0E) activation.
        let downstream = PloamFrame::configure_omcc_port_id(1);
        let ack_frame =
            PloamFrame::from_bytes(&[1, 9, 0x0e, 1, 0x0e, 1, 0, 0x10, 0, 0, 0, 0, 0xe2]).unwrap();
        let ack = PloamAck::from_frame(&ack_frame).unwrap();
        assert_eq!(ack.onu_id, 1);
        assert_eq!(ack.acknowledged_message_id, PLOAM_CONFIGURE_PORT_ID);
        assert!(ack.matches_downstream(&downstream));
        assert!(!ack.matches_downstream(&PloamFrame::configure_omcc_port_id(2)));
        assert!(!ack.matches_downstream(&PloamFrame::assign_alloc_id(1, 0x101, true)));

        // Upstream 12-byte body without CRC (as read from hardware MAC FIFOs).
        let assign = PloamFrame::assign_alloc_id(2, 0x102, true);
        let mut raw_ack = [0u8; 12];
        raw_ack[0] = 2;
        raw_ack[1] = PLOAM_UPSTREAM_ACK;
        raw_ack[2] = PLOAM_ASSIGN_ALLOC_ID;
        raw_ack[3..12].copy_from_slice(&assign.to_bytes_without_crc()[..9]);
        let parsed = PloamAck::from_raw_12(&raw_ack).unwrap();
        assert!(parsed.matches_downstream(&assign));
        assert!(!parsed.matches_downstream(&PloamFrame::assign_alloc_id(2, 0x102, false)));
    }
}
