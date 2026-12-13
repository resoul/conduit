package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"sync"
	"time"

	alphav1 "conduit_interop/gen/alphav1"
	betav1 "conduit_interop/gen/betav1"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

func must(err error, msg string) {
	if err != nil {
		log.Fatalf("%s: %v", msg, err)
	}
}

func assertEq[T comparable](got, want T, label string) {
	if got != want {
		log.Fatalf("%s mismatch: got=%v want=%v", label, got, want)
	}
}

func runAll(sharedAddr, grpcOnlyAddr string) {
	conn, err := grpc.NewClient(
		sharedAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(16*1024*1024)),
	)
	must(err, "dial shared")
	defer conn.Close()

	alpha := alphav1.NewAlphaClient(conn)
	beta := betav1.NewBetaClient(conn)

	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-trace", "go-trace-42"))
	resp, err := alpha.Inspect(ctx, &alphav1.InspectReq{
		Name: "ada",
		Role: alphav1.Role_ROLE_Admin,
		Meta: &alphav1.Meta{
			Tags:   []string{"edge", "grpc"},
			Counts: map[string]int64{"retries": 2},
		},
		Shape: &alphav1.Shape{
			Variant: &alphav1.Shape_Rect{Rect: &alphav1.ShapeRectPayload{Label: "box"}},
		},
	})
	must(err, "Inspect")
	assertEq(resp.GetTrace(), "go-trace-42", "Inspect trace")
	assertEq(resp.GetRole(), alphav1.Role_ROLE_Admin, "Inspect role")
	assertEq(resp.GetSummary(), "ada:box:retries=2", "Inspect summary")

	_, err = beta.Ping(context.Background(), &emptypb.Empty{})
	must(err, "Beta Ping Empty")

	ver, err := beta.Version(context.Background(), &emptypb.Empty{})
	must(err, "Beta Version")
	assertEq(ver.GetValue(), "0.5.1", "Beta Version")

	_, err = alpha.Inspect(context.Background(), &alphav1.InspectReq{Name: ""})
	assertEq(status.Code(err), codes.InvalidArgument, "Inspect validation")

	_, err = alpha.Inspect(context.Background(), &alphav1.InspectReq{Name: "missing"})
	assertEq(status.Code(err), codes.NotFound, "Inspect NOT_FOUND")

	_, err = alpha.Inspect(context.Background(), &alphav1.InspectReq{Name: "denied"})
	assertEq(status.Code(err), codes.PermissionDenied, "Inspect PERMISSION_DENIED")

	stNormal, err := alpha.StreamItems(context.Background(), &alphav1.StreamReq{Count: 4, FailAfter: 0})
	must(err, "StreamItems normal")
	for i := int64(0); i < 4; i++ {
		item, err := stNormal.Recv()
		must(err, "StreamItems recv")
		assertEq(item.GetSeq(), i, "StreamItems seq")
	}
	_, err = stNormal.Recv()
	assertEq(err, io.EOF, "StreamItems EOF")

	stFail, err := alpha.StreamItems(context.Background(), &alphav1.StreamReq{Count: 10, FailAfter: 3})
	must(err, "StreamItems fail")
	for i := int64(0); i < 3; i++ {
		item, err := stFail.Recv()
		must(err, fmt.Sprintf("StreamItems midstream item %d", i))
		assertEq(item.GetSeq(), i, "StreamItems midstream seq")
	}
	_, err = stFail.Recv()
	assertEq(status.Code(err), codes.NotFound, "StreamItems midstream fail code")

	cs, err := alpha.SumValues(context.Background())
	must(err, "SumValues start")
	for _, n := range []int64{10, 20, 30} {
		must(cs.Send(&alphav1.NumMsg{Val: n}), "SumValues send")
	}
	sumResp, err := cs.CloseAndRecv()
	must(err, "SumValues close")
	assertEq(sumResp.GetValue(), int64(60), "SumValues total")

	bidi, err := alpha.Chat(context.Background())
	must(err, "Chat start")
	for i := int64(1); i <= 3; i++ {
		must(bidi.Send(&alphav1.ChatMsg{Body: fmt.Sprintf("msg-%d", i)}), "Chat send")
		reply, err := bidi.Recv()
		must(err, "Chat recv")
		assertEq(reply.GetBody(), fmt.Sprintf("echo:msg-%d", i), "Chat reply")
	}
	must(bidi.CloseSend(), "Chat CloseSend")
	_, err = bidi.Recv()
	assertEq(err, io.EOF, "Chat EOF")

	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			c := metadata.NewOutgoingContext(
				context.Background(),
				metadata.Pairs("x-batch", "go", "x-trace", fmt.Sprintf("hpack-concurrent-%d", idx), "x-custom-huff", "abcdefghijklmnopqrstuvwxyz0123456789"),
			)
			if idx%2 == 0 {
				r, err := alpha.Inspect(c, &alphav1.InspectReq{
					Name: fmt.Sprintf("u%d", idx),
					Role: alphav1.Role_ROLE_Viewer,
				})
				if err != nil {
					errs <- err
					return
				}
				if r.GetTrace() != fmt.Sprintf("hpack-concurrent-%d", idx) {
					errs <- fmt.Errorf("bad trace %q", r.GetTrace())
				}
			} else {
				st, err := alpha.StreamItems(c, &alphav1.StreamReq{Count: 3, FailAfter: 0})
				if err != nil {
					errs <- err
					return
				}
				cnt := 0
				for {
					_, err := st.Recv()
					if err == io.EOF {
						break
					}
					if err != nil {
						errs <- err
						return
					}
					cnt++
				}
				if cnt != 3 {
					errs <- fmt.Errorf("expected 3 items, got %d", cnt)
				}
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for e := range errs {
		must(e, "concurrent 64 RPC")
	}

	bulk, err := alpha.BulkBytes(context.Background(), &alphav1.BulkReq{Chunks: 160, ChunkSize: 65536})
	must(err, "BulkBytes")
	totalBytes := 0
	for {
		chunk, err := bulk.Recv()
		if err == io.EOF {
			break
		}
		must(err, "BulkBytes recv")
		if len(chunk.GetPayload()) != 65536 || !bytes.Equal(chunk.GetPayload()[:4], []byte("CNDT")) {
			log.Fatalf("corrupt bulk chunk len=%d", len(chunk.GetPayload()))
		}
		totalBytes += len(chunk.GetPayload())
		time.Sleep(2 * time.Millisecond)
	}
	assertEq(totalBytes, 160*65536, "BulkBytes 10 MiB total")

	cCancel, cancelFn := context.WithCancel(context.Background())
	cSt, err := alpha.SlowStream(cCancel, &alphav1.DelayReq{Ms: 5000})
	must(err, "SlowStream start")
	first, err := cSt.Recv()
	must(err, "SlowStream first")
	assertEq(first.GetSeq(), int64(0), "SlowStream first seq")
	cancelFn()
	_, err = cSt.Recv()
	if status.Code(err) != codes.Canceled {
		log.Fatalf("expected Canceled after cancelFn, got %v", err)
	}

	cTimeout, cancelTimeout := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancelTimeout()
	_, err = alpha.SlowUnary(cTimeout, &alphav1.DelayReq{Ms: 2000})
	assertEq(status.Code(err), codes.DeadlineExceeded, "SlowUnary DEADLINE_EXCEEDED")

	if grpcOnlyAddr != "" {
		gconn, err := grpc.NewClient(grpcOnlyAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
		must(err, "dial grpc-only")
		defer gconn.Close()
		gAlpha := alphav1.NewAlphaClient(gconn)
		gr, err := gAlpha.Inspect(context.Background(), &alphav1.InspectReq{Name: "grpc-only", Role: alphav1.Role_ROLE_Admin})
		must(err, "grpc-only Inspect")
		assertEq(gr.GetRole(), alphav1.Role_ROLE_Admin, "grpc-only role")
	}

	fmt.Println("GO_INTEROP_OK")
}

func main() {
	shared := flag.String("shared", "", "shared HTTP+gRPC host:port")
	grpcOnly := flag.String("grpc-only", "", "gRPC-only host:port")
	flag.Parse()
	if *shared == "" {
		log.Fatal("--shared is required")
	}
	runAll(*shared, *grpcOnly)
}
