# A stand-in for the guest's measured egress proxy, for run.sh only: an HTTP CONNECT proxy on port 18080 that
# allows exactly the destinations of projects/umbradb-preview/metadata.json's `outbound` (passed as argv: host:port ...).
import asyncio
import sys

ALLOWED = set(sys.argv[1:])


async def relay(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


async def handle(reader, writer):
    try:
        head = await reader.readuntil(b"\r\n\r\n")
        method, target, _ = head.split(b"\r\n", 1)[0].decode("ascii").split(" ", 2)
        if method != "CONNECT" or target not in ALLOWED:
            print(f"refused {method} {target}", flush=True)
            writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            await writer.drain()
            writer.close()
            return
        host, port = target.rsplit(":", 1)
        up_reader, up_writer = await asyncio.open_connection(host, int(port))
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        print(f"tunnel {target}", flush=True)
        await asyncio.gather(relay(reader, up_writer), relay(up_reader, writer), return_exceptions=True)
    except (OSError, ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as error:
        print(f"error {type(error).__name__}", flush=True)
        writer.close()


async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", 18080)
    print(f"egress stand-in allows {sorted(ALLOWED)}", flush=True)
    async with server:
        await server.serve_forever()


asyncio.run(main())
