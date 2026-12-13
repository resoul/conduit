import argparse
import concurrent.futures
import sys
import threading
import time
import grpc
from google.protobuf import empty_pb2

import alpha_v1_pb2 as alpha_pb2
import alpha_v1_pb2_grpc as alpha_grpc
import beta_v1_pb2 as beta_pb2
import beta_v1_pb2_grpc as beta_grpc


def run_all(shared_addr: str, grpc_only_addr: str) -> None:
    opts = [("grpc.max_receive_message_length", 16 * 1024 * 1024)]
    with grpc.insecure_channel(shared_addr, options=opts) as channel:
        alpha = alpha_grpc.AlphaStub(channel)
        beta = beta_grpc.BetaStub(channel)

        # 1. Unary + metadata + nested + enum + oneof + list + map.
        resp = alpha.Inspect(
            alpha_pb2.InspectReq(
                name="grace",
                role=alpha_pb2.ROLE_Admin,
                meta=alpha_pb2.Meta(tags=["py", "h2c"], counts={"k": 7}),
                shape=alpha_pb2.Shape(rect=alpha_pb2.ShapeRectPayload(label="card")),
            ),
            metadata=[("x-trace", "py-trace-99")],
        )
        assert resp.trace == "py-trace-99", resp
        assert resp.role == alpha_pb2.ROLE_Admin, resp
        assert resp.summary == "grace:card:k=7", resp

        # Beta package on shared port + Empty.
        beta.Ping(empty_pb2.Empty())
        ver = beta.Version(empty_pb2.Empty())
        assert ver.value == "0.5.1", ver

        # Trailers-only errors.
        for name, expected_code in [
            ("", grpc.StatusCode.INVALID_ARGUMENT),
            ("missing", grpc.StatusCode.NOT_FOUND),
            ("denied", grpc.StatusCode.PERMISSION_DENIED),
        ]:
            try:
                alpha.Inspect(alpha_pb2.InspectReq(name=name))
                raise AssertionError(f"expected {expected_code} for name={name!r}")
            except grpc.RpcError as err:
                assert err.code() == expected_code, f"got {err.code()} want {expected_code}"

        # 2. Server stream & midstream ch.fail preserving 3 items in order + NOT_FOUND.
        items = list(alpha.StreamItems(alpha_pb2.StreamReq(count=4, fail_after=0)))
        assert [x.seq for x in items] == [0, 1, 2, 3], items

        received = []
        try:
            for item in alpha.StreamItems(alpha_pb2.StreamReq(count=10, fail_after=3)):
                received.append(item.seq)
            raise AssertionError("expected NOT_FOUND after 3 items")
        except grpc.RpcError as err:
            assert err.code() == grpc.StatusCode.NOT_FOUND, err.code()
        assert received == [0, 1, 2], f"unexpected partial stream {received}"

        # 3. Client stream & Bidi.
        def gen_nums():
            for n in (5, 10, 15):
                yield alpha_pb2.NumMsg(val=n)

        total = alpha.SumValues(gen_nums())
        assert total.value == 30, total

        def gen_chat():
            for i in range(1, 4):
                yield alpha_pb2.ChatMsg(body=f"hi-{i}")

        replies = [r.body for r in alpha.Chat(gen_chat())]
        assert replies == ["echo:hi-1", "echo:hi-2", "echo:hi-3"], replies

        # 4. 64 concurrent RPCs on a single grpcio channel + custom metadata HPACK.
        ready = threading.Barrier(64, timeout=10)

        def one_concurrent(idx: int):
            ready.wait()
            md = [
                ("x-batch", "python"),
                ("x-trace", f"py-hpack-{idx}"),
                ("x-custom-huff", "zyxwvutsrqponmlkjihgfedcba9876543210"),
            ]
            if idx % 2 == 0:
                r = alpha.Inspect(alpha_pb2.InspectReq(name=f"p{idx}", role=alpha_pb2.ROLE_Viewer), metadata=md)
                assert r.trace == f"py-hpack-{idx}"
            else:
                seqs = [x.seq for x in alpha.StreamItems(alpha_pb2.StreamReq(count=3, fail_after=0), metadata=md)]
                assert seqs == [0, 1, 2], seqs

        with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
            futures = [pool.submit(one_concurrent, i) for i in range(64)]
            for fut in futures:
                fut.result()

        # 5. Slow consumer reading 10 MiB (160 x 64 KiB) with 2ms sleep.
        total_bytes = 0
        for chunk in alpha.BulkBytes(alpha_pb2.BulkReq(chunks=160, chunk_size=65536)):
            assert len(chunk.payload) == 65536 and chunk.payload[:4] == b"CNDT"
            total_bytes += len(chunk.payload)
            time.sleep(0.002)
        assert total_bytes == 160 * 65536, total_bytes

        # 6. Client cancellation & server deadline.
        stream_call = alpha.SlowStream(alpha_pb2.DelayReq(ms=5000))
        first = next(stream_call)
        assert first.seq == 0
        assert stream_call.cancel(), "SlowStream was already finished"
        try:
            next(stream_call)
            raise AssertionError("received a message after cancellation")
        except grpc.RpcError as err:
            assert err.code() == grpc.StatusCode.CANCELLED, err.code()

        try:
            alpha.SlowUnary(alpha_pb2.DelayReq(ms=2000), timeout=0.06)
            raise AssertionError("expected DEADLINE_EXCEEDED")
        except grpc.RpcError as err:
            assert err.code() == grpc.StatusCode.DEADLINE_EXCEEDED, err.code()

    if grpc_only_addr:
        with grpc.insecure_channel(grpc_only_addr) as gch:
            ga = alpha_grpc.AlphaStub(gch)
            gr = ga.Inspect(alpha_pb2.InspectReq(name="py-only", role=alpha_pb2.ROLE_Admin))
            assert gr.role == alpha_pb2.ROLE_Admin

    print("PY_INTEROP_OK")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--shared", required=True)
    ap.add_argument("--grpc-only", default="")
    args = ap.parse_args()
    run_all(args.shared, args.grpc_only)
