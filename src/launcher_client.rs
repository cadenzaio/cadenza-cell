use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use cadenza_chamber::canonical_bytes;

use crate::{
    CellError, CellFailureCode, LauncherAuthorization, LauncherCommand,
    LauncherProcessStatus, LauncherReceipt, LauncherResponse,
};

const MAXIMUM_CLIENT_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

pub struct LauncherClient {
    socket: OwnedFd,
    maximum_response_bytes: usize,
    next_request: u64,
}

impl LauncherClient {
    pub fn from_owned_fd(
        socket: OwnedFd,
        maximum_response_bytes: usize,
    ) -> Result<Self, CellError> {
        if maximum_response_bytes == 0
            || maximum_response_bytes > MAXIMUM_CLIENT_RESPONSE_BYTES
        {
            return Err(protocol_invalid(
                "launcher response bound is outside client limits",
            ));
        }
        let socket_type = unsafe {
            let mut value: libc::c_int = 0;
            let mut length = mem::size_of::<libc::c_int>() as libc::socklen_t;
            let result = libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut value as *mut libc::c_int).cast(),
                &mut length,
            );
            (result, value, length)
        };
        if socket_type
            != (
                0,
                libc::SOCK_SEQPACKET,
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        {
            return Err(protocol_invalid(
                "inherited launcher descriptor is not SOCK_SEQPACKET",
            ));
        }
        Ok(Self {
            socket,
            maximum_response_bytes,
            next_request: 1,
        })
    }

    pub fn connect(
        socket_path: &Path,
        maximum_response_bytes: usize,
    ) -> Result<Self, CellError> {
        if maximum_response_bytes == 0
            || maximum_response_bytes > MAXIMUM_CLIENT_RESPONSE_BYTES
        {
            return Err(protocol_invalid(
                "launcher response bound is outside client limits",
            ));
        }
        let path = socket_path.as_os_str().as_bytes();
        let socket = unsafe {
            libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0)
        };
        if socket < 0 {
            return Err(io_failure("create launcher socket"));
        }
        let socket = unsafe { OwnedFd::from_raw_fd(socket) };
        let mut address: libc::sockaddr_un = unsafe { mem::zeroed() };
        if path.is_empty() || path.len() >= address.sun_path.len() {
            return Err(protocol_invalid("launcher socket path is invalid"));
        }
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (destination, source) in address.sun_path.iter_mut().zip(path) {
            *destination = *source as libc::c_char;
        }
        let address_length = mem::size_of::<libc::sa_family_t>()
            .checked_add(path.len())
            .and_then(|length| length.checked_add(1))
            .and_then(|length| libc::socklen_t::try_from(length).ok())
            .ok_or_else(|| protocol_invalid("launcher socket path is invalid"))?;
        let connected = unsafe {
            libc::connect(
                socket.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                address_length,
            )
        };
        if connected != 0 {
            return Err(io_failure("connect launcher socket"));
        }
        Self::from_owned_fd(socket, maximum_response_bytes)
    }

    pub fn launch<D: AsRawFd, C: AsRawFd>(
        &mut self,
        authorization: LauncherAuthorization,
        chamber_descriptor: &D,
        custody_descriptor: &C,
    ) -> Result<LauncherReceipt, CellError> {
        let request_id = self.request_id()?;
        let command = LauncherCommand::Launch {
            request_id: request_id.clone(),
            authorization: Box::new(authorization),
        };
        self.exchange(
            command,
            &[
                chamber_descriptor.as_raw_fd(),
                custody_descriptor.as_raw_fd(),
            ],
        )
        .and_then(|response| match response {
            LauncherResponse::Launched {
                request_id: response_id,
                receipt,
            } if response_id == request_id => Ok(receipt),
            LauncherResponse::Failure {
                request_id: response_id,
                code,
                message,
            } if response_id == request_id => Err(remote_failure(&code, message)),
            _ => Err(protocol_invalid("launcher launch response is invalid")),
        })
    }

    pub fn status(
        &mut self,
        launch_handle: impl Into<String>,
    ) -> Result<LauncherProcessStatus, CellError> {
        let request_id = self.request_id()?;
        let command = LauncherCommand::Status {
            request_id: request_id.clone(),
            launch_handle: launch_handle.into(),
        };
        self.exchange(command, &[])
            .and_then(|response| match response {
                LauncherResponse::Status {
                    request_id: response_id,
                    status,
                } if response_id == request_id => Ok(status),
                LauncherResponse::Failure {
                    request_id: response_id,
                    code,
                    message,
                } if response_id == request_id => Err(remote_failure(&code, message)),
                _ => Err(protocol_invalid("launcher status response is invalid")),
            })
    }

    pub fn stop(
        &mut self,
        launch_handle: impl Into<String>,
    ) -> Result<LauncherProcessStatus, CellError> {
        let request_id = self.request_id()?;
        let command = LauncherCommand::Stop {
            request_id: request_id.clone(),
            launch_handle: launch_handle.into(),
        };
        self.exchange(command, &[])
            .and_then(|response| match response {
                LauncherResponse::Stopped {
                    request_id: response_id,
                    status,
                } if response_id == request_id => Ok(status),
                LauncherResponse::Failure {
                    request_id: response_id,
                    code,
                    message,
                } if response_id == request_id => Err(remote_failure(&code, message)),
                _ => Err(protocol_invalid("launcher stop response is invalid")),
            })
    }

    fn exchange(
        &self,
        command: LauncherCommand,
        descriptors: &[RawFd],
    ) -> Result<LauncherResponse, CellError> {
        let value = serde_json::to_value(command).map_err(|error| {
            protocol_invalid(format!("launcher request cannot be serialized: {error}"))
        })?;
        let payload = canonical_bytes(&value).map_err(|error| {
            protocol_invalid(format!("launcher request is not canonical: {error}"))
        })?;
        send_packet(self.socket.as_raw_fd(), &payload, descriptors)?;
        receive_response(self.socket.as_raw_fd(), self.maximum_response_bytes)
    }

    fn request_id(&mut self) -> Result<String, CellError> {
        let sequence = self.next_request;
        self.next_request = sequence.checked_add(1).ok_or_else(|| {
            protocol_invalid("launcher client request sequence exhausted")
        })?;
        Ok(format!("launcher-request.{sequence:08}"))
    }
}

fn send_packet(
    socket: RawFd,
    payload: &[u8],
    descriptors: &[RawFd],
) -> Result<(), CellError> {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    if descriptors.len() > 2 {
        return Err(protocol_invalid(
            "launcher request carries too many descriptors",
        ));
    }
    let descriptor_bytes = mem::size_of_val(descriptors);
    let mut control = (!descriptors.is_empty()).then(|| {
        vec![0_u8; unsafe { libc::CMSG_SPACE(descriptor_bytes as u32) as usize }]
    });
    if let Some(control) = control.as_mut() {
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = control.len();
        let header = unsafe { libc::CMSG_FIRSTHDR(&message) };
        if header.is_null() {
            return Err(protocol_invalid(
                "launcher descriptor control message cannot be created",
            ));
        }
        unsafe {
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(descriptor_bytes as u32) as usize;
            std::ptr::copy_nonoverlapping(
                descriptors.as_ptr(),
                libc::CMSG_DATA(header).cast::<RawFd>(),
                descriptors.len(),
            );
        }
    }
    let sent = unsafe { libc::sendmsg(socket, &message, libc::MSG_NOSIGNAL) };
    if sent != isize::try_from(payload.len()).expect("bounded launcher request") {
        return Err(io_failure("send launcher request"));
    }
    Ok(())
}

fn receive_response(
    socket: RawFd,
    maximum_bytes: usize,
) -> Result<LauncherResponse, CellError> {
    let mut payload = vec![0_u8; maximum_bytes];
    let received = unsafe {
        libc::recv(
            socket,
            payload.as_mut_ptr().cast(),
            payload.len(),
            libc::MSG_TRUNC,
        )
    };
    if received == 0 {
        return Err(protocol_invalid("launcher service disconnected"));
    }
    if received < 0 {
        return Err(io_failure("receive launcher response"));
    }
    let received = usize::try_from(received).expect("positive launcher response length");
    if received > maximum_bytes {
        return Err(protocol_invalid("launcher response exceeded its bound"));
    }
    payload.truncate(received);
    let value: serde_json::Value = serde_json::from_slice(&payload).map_err(|error| {
        protocol_invalid(format!("launcher response is invalid JSON: {error}"))
    })?;
    let canonical = canonical_bytes(&value).map_err(|error| {
        protocol_invalid(format!("launcher response is not canonical: {error}"))
    })?;
    if canonical != payload {
        return Err(protocol_invalid("launcher response is not canonical"));
    }
    serde_json::from_value(value).map_err(|error| {
        protocol_invalid(format!("launcher response contract is invalid: {error}"))
    })
}

fn remote_failure(code: &str, message: String) -> CellError {
    let code = match code {
        "LauncherDenied" => CellFailureCode::LauncherDenied,
        "LauncherProtocolInvalid" => CellFailureCode::LauncherProtocolInvalid,
        "LauncherUnavailable" => CellFailureCode::LauncherUnavailable,
        _ => CellFailureCode::LauncherProtocolInvalid,
    };
    CellError::new(code, format!("launcher rejected request: {message}"))
}

fn io_failure(operation: &str) -> CellError {
    CellError::new(
        CellFailureCode::LauncherUnavailable,
        format!("{operation}: {}", std::io::Error::last_os_error()),
    )
}

fn protocol_invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::LauncherProtocolInvalid, message)
}

#[cfg(test)]
mod tests {
    use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;

    use super::*;

    #[test]
    fn inherited_launcher_descriptor_must_be_seqpacket() {
        let (stream, _) = UnixStream::pair().unwrap();
        let descriptor = unsafe { OwnedFd::from_raw_fd(stream.into_raw_fd()) };

        let error = match LauncherClient::from_owned_fd(descriptor, 65_536) {
            Ok(_) => panic!("SOCK_STREAM descriptor was accepted"),
            Err(error) => error,
        };

        assert_eq!(error.code, CellFailureCode::LauncherProtocolInvalid);
    }

    #[test]
    fn inherited_seqpacket_descriptor_is_accepted() {
        let mut descriptors = [0_i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    descriptors.as_mut_ptr(),
                )
            },
            0
        );
        let client = unsafe { OwnedFd::from_raw_fd(descriptors[0]) };
        let _peer = unsafe { OwnedFd::from_raw_fd(descriptors[1]) };

        LauncherClient::from_owned_fd(client, 65_536).unwrap();
    }
}
