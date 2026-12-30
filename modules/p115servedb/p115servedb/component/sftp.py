#!/usr/bin/env python3
# encoding: utf-8

__all__ = ["P115Server", "P115SFTPHandle", "P115SFTPServer", "P115RequestHandler"]

from collections.abc import Callable
from functools import partial, update_wrapper
from os import PathLike
from pathlib import Path
from socketserver import BaseRequestHandler, BaseServer, ThreadingTCPServer
from time import sleep

from p115client import P115Client
from paramiko import (
    ServerInterface, SFTPServerInterface, SFTPAttributes, 
    SFTPServer, SFTPHandle, RSAKey, Transport, 
)
from paramiko.common import AUTH_SUCCESSFUL, OPEN_SUCCEEDED
from paramiko.sftp import SFTP_FAILURE, SFTP_OK
from path_predicate import MappingPath
from richlog_fs import access_log, get_logger

if __name__ == "__main__":
    from base import DavFS # type: ignore
else:
    from .base import DavFS

logger = get_logger("p115servedb:sftp")
log = access_log(logger=logger, level=None)


def clean_response(func, /):
    def wrapper(*args, **kwds):
        try:
            value = func(*args, **kwds)
        except OSError as e:
            if errno := e.errno:
                return SFTPServer.convert_errno(errno)
            return SFTP_FAILURE
        if value is None:
            return SFTP_OK
        return value
    return update_wrapper(wrapper, func)


class P115Server(ServerInterface):

    def __init__(self, /,
        client: str | PathLike | P115Client = Path("~/115-cookies.txt").expanduser(), 
        dbfile: str | PathLike = "", 
        predicate: None | Callable[[MappingPath], bool] = None, 
        strm_predicate: None | Callable[[MappingPath], bool] = None, 
        strm_origin: str = "http://localhost:8000", 
    ):
        self.fs = DavFS(
            client=client, 
            dbfile=dbfile, 
            predicate=predicate, 
            strm_predicate=strm_predicate, 
            strm_origin=strm_origin, 
        )

    def check_auth_password(self, username, password):
        return AUTH_SUCCESSFUL

    def check_auth_publickey(self, username, key):
        return AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        return OPEN_SUCCEEDED

    def get_allowed_auths(self, username):
        return "password,publickey"


class P115SFTPHandle(SFTPHandle):
    _stat: SFTPAttributes

    def stat(self, /) -> SFTPAttributes:
        return self._stat


class P115SFTPServer(SFTPServerInterface):

    def __init__(self, /, server: P115Server, *args, **kwargs):
        super().__init__(server, *args, **kwargs)
        self.server = server
        self.fs = server.fs

    @clean_response
    @log
    def stat(self, /, path: str) -> SFTPAttributes:
        attr = self.fs.attr(self.canonicalize(path))
        return SFTPAttributes.from_stat(
            self.fs.attr_to_stat(attr), 
            filename=attr["name"], 
        )

    lstat = stat

    @clean_response
    @log
    def list_folder(self, /, path: str) -> list[SFTPAttributes]:
        to_stat = self.fs.attr_to_stat
        return [ 
            SFTPAttributes.from_stat(to_stat(a), filename=a["name"])
            for a in self.fs.listdir(self.canonicalize(path))
        ]

    @clean_response
    @log
    def open(
        self, 
        /, 
        path: str, 
        flags: int = 0, 
        attr: None | SFTPAttributes = None, 
    ) -> P115SFTPHandle:
        path = self.canonicalize(path)
        file = self.fs.open(path)
        fobj = P115SFTPHandle(0)
        setattr(fobj, "readfile", file)
        setattr(fobj, "filename", path)
        fobj._stat = self.stat(path)
        return fobj


class P115RequestHandler(BaseRequestHandler):

    def __init__(
        self, 
        /, 
        request, 
        client_address, 
        server, 
        *, 
        client: str | PathLike | P115Client = Path("~/115-cookies.txt").expanduser(), 
        dbfile: str | PathLike = "", 
        predicate: None | Callable[[MappingPath], bool] = None, 
        strm_predicate: None | Callable[[MappingPath], bool] = None, 
        strm_origin: str = "http://localhost:8000", 
        server_key = None, 
    ):
        if not server_key:
            server_key = RSAKey.generate(1024)
        self.client = client
        self.dbfile = dbfile
        self.predicate=predicate
        self.strm_predicate=strm_predicate
        self.strm_origin=strm_origin
        self.server_key = server_key
        super().__init__(request, client_address, server)

    def handle(self, /):
        logger.info("Connection from %s", self.client_address)
        transport = Transport(self.request)
        transport.add_server_key(self.server_key)
        transport.set_subsystem_handler("sftp", SFTPServer, P115SFTPServer)
        server = P115Server(
            client=self.client, 
            dbfile=self.dbfile, 
            predicate=self.predicate, 
            strm_predicate=self.strm_predicate, 
            strm_origin=self.strm_origin, 
        )
        transport.start_server(server=server)
        channel = transport.accept()
        while transport.is_active():
            sleep(1)

    @classmethod
    def make_server(
        cls, 
        /, 
        client: str | PathLike | P115Client = Path("~/115-cookies.txt").expanduser(), 
        dbfile: str | PathLike = "", 
        predicate: None | Callable[[MappingPath], bool] = None, 
        strm_predicate: None | Callable[[MappingPath], bool] = None, 
        strm_origin: str = "http://localhost:8000", 
        host: str = "0.0.0.0", 
        port: int = 0, 
        server_key = None, 
        tcp_server_class: type[BaseServer] = ThreadingTCPServer, 
    ):
        if not server_key:
            server_key = RSAKey.generate(1024)
        setattr(tcp_server_class, "allow_reuse_address", True)
        return tcp_server_class(
            (host, port), 
            partial(
                cls, 
                client=client, 
                dbfile=dbfile, 
                predicate=predicate, 
                strm_predicate=strm_predicate, 
                strm_origin=strm_origin, 
                server_key=server_key, 
            ), 
        )


if __name__ == "__main__":
    sftp_server = P115RequestHandler.make_server()
    host, port = sftp_server.server_address
    print(f"\x1b[1;5;36mSFTP\x1b[0m server running on \x1b[4;34msftp://{host}:{port}\x1b[0m")
    sftp_server.serve_forever()

