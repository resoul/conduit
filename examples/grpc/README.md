# gRPC & Protobuf Service Example

Demonstrates a shared HTTP/1.1 + `h2c` gRPC server using `cdt.grpc`, `@proto.package`, `@proto.tag`, `@grpc.status`, `stream T` (`Chan<T>`), and `@validation.*` rules.

## Run

```bash
# Start HTTP/1.1 + gRPC on 127.0.0.1:8080
conduit run examples/grpc/main.cdt --allow-net

# Run unit tests (calls Tasks.CreateTask / Tasks.WatchTasks directly)
conduit test examples/grpc/main.cdt

# Export proto3 schema and inspect RPC routes
conduit proto examples/grpc/main.cdt
conduit routes examples/grpc/main.cdt
```
