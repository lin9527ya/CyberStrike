#![allow(clippy::all)]
#[allow(dead_code, unused_imports, unused_qualifications, non_snake_case, clippy::all)]
pub mod cyberstrike {
    #[allow(dead_code, unused_imports, unused_qualifications, non_snake_case, clippy::all)]
    pub mod v1 {
        include!("generated/cyberstrike.v1.rs");
    }
}
pub use cyberstrike::v1::*;
