use crate::error::Result;
use crate::lenient::Fields;

/// The names mihomo's `common.SetCongestionController` knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Congestion {
    Cubic,
    NewReno,
    Bbr,
}

impl Congestion {
    pub fn parse(name: &str) -> Option<Congestion> {
        match name {
            "cubic" => Some(Congestion::Cubic),
            "new_reno" => Some(Congestion::NewReno),
            "bbr" | "bbr_meta_v1" | "bbr_meta_v2" => Some(Congestion::Bbr),
            _ => None,
        }
    }
}

pub(crate) fn congestion_controller(f: &mut Fields<'_>) -> Result<String> {
    let key = "congestion-controller";
    let name = f.string(key)?;
    if !name.is_empty() && Congestion::parse(&name).is_none() {
        f.note_skipped(key, "unknown name; Cubic is used");
    }
    Ok(name)
}
