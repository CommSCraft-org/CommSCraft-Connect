//! The stand-in for [`crate::hw`] where there is no VA-API (Windows, macOS): every GPU path
//! reports that it is not there, so encoders and decoders use the CPU. No `unsafe` code.

use ffmpeg_next as ff;

use crate::Error;

fn not_here() -> Error {
    Error::NoHardware("no VA-API on this system".into())
}

/// VA-API devices exist on Linux only.
pub fn set_device(_path: &str) -> Result<(), Error> {
    Err(not_here())
}

/// A decoder gets no GPU device here.
pub(crate) fn attach_decoder_device(_ctx: &mut ff::codec::context::Context) -> Result<(), Error> {
    Err(not_here())
}

/// A pool of GPU surfaces, which cannot exist here (no value of this type can be made).
pub(crate) enum VaapiFrames {}

impl VaapiFrames {
    pub(crate) fn new(_width: u32, _height: u32) -> Result<VaapiFrames, Error> {
        Err(not_here())
    }

    pub(crate) fn attach(&self, _ctx: &mut ff::codec::context::Context) -> Result<(), Error> {
        match *self {}
    }

    pub(crate) fn upload(&self, _nv12: &ff::frame::Video) -> Result<ff::frame::Video, Error> {
        match *self {}
    }
}
