# Copyright (C) 2010-2015 Cuckoo Foundation, Optiv, Inc. (brad.spengler@optiv.com)
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import logging
import socket
import traceback
from ctypes import addressof, byref, c_int, c_void_p, create_string_buffer, sizeof
from threading import Thread

from lib.common.defines import (
    ADVAPI32,
    ERROR_MORE_DATA,
    ERROR_PIPE_CONNECTED,
    INVALID_HANDLE_VALUE,
    KERNEL32,
    PIPE_ACCESS_INBOUND,
    PIPE_READMODE_MESSAGE,
    PIPE_TYPE_MESSAGE,
    PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
    SECURITY_ATTRIBUTES,
    SECURITY_DESCRIPTOR,
)

log = logging.getLogger()

BUFSIZE = 512
LOGBUFSIZE = 16384
INVALID_HANDLE_VALUE_PTR = c_void_p(-1).value

# Ensure WinAPI returns proper handle-sized values on 64-bit.
KERNEL32.CreateNamedPipeW.restype = c_void_p


class LogServerThread(Thread):
    """Cuckoo Log Server.

    This Log Server receives the BSON-encoded logs from cuckoomon loaded in an individual process
    and forwards them on to the resultserver on the process' behalf, avoiding the need for winsock
    in cuckoomon and escaping some deadlock issues that can arise from the use of winsock APIs at
    crucial points in process execution (like the final termination) and also allowing us to again
    use synchronous logging without side-effects.
    """

    def __init__(self, h_pipe, result_ip, result_port):
        """@param pipe_name: Cuckoo Log Server PIPE name."""
        Thread.__init__(self)
        self.h_pipe = h_pipe
        self.resultserver_ip = result_ip
        self.resultserver_port = result_port
        self.resultserver_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.resultserver_socket.connect((self.resultserver_ip, self.resultserver_port))
        self.do_run = True

    def stop(self):
        """Stop Log Server."""
        self.do_run = False
        self.resultserver_socket.close()
        if self.h_pipe != 0:
            KERNEL32.CloseHandle(self.h_pipe)

    def handle_logs(self):
        # Read the data submitted to the Log Server.
        while True:
            data = b""
            while True:
                bytes_read = c_int(0)
                buf = create_string_buffer(LOGBUFSIZE)
                success = KERNEL32.ReadFile(self.h_pipe, buf, sizeof(buf), byref(bytes_read), None)
                try:
                    data += buf.raw[: bytes_read.value]
                except MemoryError:
                    log.error("MemoryError just occurred")
                    break
                if success or KERNEL32.GetLastError() != ERROR_MORE_DATA:
                    break

            if not success:
                # ReadFile failed without returning a complete message: the client end of the pipe
                # is gone (e.g. the monitored process exited). Discard any partial message and stop
                # instead of busy-looping or forwarding a truncated BSON frame.
                self.do_run = False
                return

            # got an entire message, send it off to the resultserver
            if data:
                try:
                    self.resultserver_socket.sendall(data)
                except OSError as e:
                    # The result server closes at the end of the analysis while monitored
                    # processes can still be logging, so losing this socket is an expected
                    # end-of-run condition rather than a failure worth a traceback.
                    log.debug("Log forwarding stopped, result server closed: %s", e)
                    self.do_run = False
                    return

    def run(self):
        """Create and run Log Server.
        @return: operation status.
        """
        try:
            # Run once: looping would retry ConnectNamedPipe on the handle closed below and spin.
            if self.do_run:
                # Create the Named Pipe.
                # If we receive a connection to the pipe, we invoke the handler.
                if KERNEL32.ConnectNamedPipe(self.h_pipe, None) or KERNEL32.GetLastError() == ERROR_PIPE_CONNECTED:
                    self.handle_logs()

                KERNEL32.CloseHandle(self.h_pipe)
                self.resultserver_socket.close()

            return True
        except Exception as e:
            print(e)
            self.resultserver_socket.close()
            if self.h_pipe != 0:
                KERNEL32.CloseHandle(self.h_pipe)
            error_exc = traceback.format_exc()
            log.exception(error_exc)
            return True


class LogServer:
    def __init__(self, result_ip, result_port, logserver_path):
        # Create the Named Pipe.
        sd = SECURITY_DESCRIPTOR()
        sa = SECURITY_ATTRIBUTES()
        ADVAPI32.InitializeSecurityDescriptor(byref(sd), 1)
        ADVAPI32.SetSecurityDescriptorDacl(byref(sd), True, None, False)
        sa.nLength = sizeof(SECURITY_ATTRIBUTES)
        sa.bInheritHandle = False
        sa.lpSecurityDescriptor = addressof(sd)

        h_pipe = KERNEL32.CreateNamedPipeW(
            logserver_path,
            PIPE_ACCESS_INBOUND,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            BUFSIZE,
            LOGBUFSIZE,
            0,
            byref(sa),
        )

        if h_pipe in (None, INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE_PTR):
            log.warning("Unable to create log server pipe")
            return

        logserver = LogServerThread(h_pipe, result_ip, result_port)
        logserver.daemon = True
        logserver.start()
