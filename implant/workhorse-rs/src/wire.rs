use prost::Message;

use crate::pb;

pub const FRAME_VERSION: u32 = 1;
pub const BUNDLE_VERSION: u32 = 1;

#[derive(Debug, Clone)]
pub struct WireError(pub String);

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for WireError {}

pub fn encode_frame_bundle(bundle: &pb::FrameBundle) -> Result<Vec<u8>, WireError> {
    validate_frame_bundle(bundle)?;
    Ok(bundle.encode_to_vec())
}

pub fn decode_frame_bundle(data: &[u8]) -> Result<pb::FrameBundle, WireError> {
    if data.is_empty() {
        return Err(WireError("wire: empty bundle".into()));
    }
    let bundle = pb::FrameBundle::decode(data).map_err(|e| WireError(format!("wire: unmarshal: {e}")))?;
    validate_frame_bundle(&bundle)?;
    Ok(bundle)
}

pub fn validate_frame_bundle(bundle: &pb::FrameBundle) -> Result<(), WireError> {
    if bundle.version != BUNDLE_VERSION {
        return Err(WireError(format!(
            "wire: bundle version {} (want {})",
            bundle.version, BUNDLE_VERSION
        )));
    }
    for (i, f) in bundle.frames.iter().enumerate() {
        validate_frame(f).map_err(|e| WireError(format!("wire: frame[{i}]: {e}")))?;
    }
    Ok(())
}

pub fn validate_frame(frame: &pb::Frame) -> Result<(), WireError> {
    let h = frame.header.as_ref().ok_or_else(|| WireError("wire: nil header".into()))?;
    if h.version != FRAME_VERSION {
        return Err(WireError(format!("wire: frame version {} (want {})", h.version, FRAME_VERSION)));
    }
    if h.r#type == pb::FrameType::Unspecified as i32 {
        return Err(WireError("wire: unspecified frame type".into()));
    }
    if h.priority == pb::FramePriority::Unspecified as i32 {
        return Err(WireError("wire: unspecified frame priority".into()));
    }
    if h.payload_size != frame.payload.len() as u32 {
        return Err(WireError(format!(
            "wire: payload_size {} != payload length {}",
            h.payload_size,
            frame.payload.len()
        )));
    }
    Ok(())
}

pub fn make_frame(frame_type: pb::FrameType, priority: pb::FramePriority, sequence: u64, task_id: &str, payload: Vec<u8>) -> pb::Frame {
    let header = pb::FrameHeader {
        version: FRAME_VERSION,
        r#type: frame_type as i32,
        priority: priority as i32,
        stream_id: 0,
        sequence,
        task_id: task_id.to_string(),
        trace: None,
        payload_size: payload.len() as u32,
        flags: 0,
    };
    pb::Frame { header: Some(header), payload }
}
