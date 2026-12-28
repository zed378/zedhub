package transport

import (
	"context"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// rotateNodeKey answers a key change and ends the stream. Every netmap of this
// session would be built for the old key, so the node connects again (ADR-208).
func (s *controlService) rotateNodeKey(
	ctx context.Context,
	session *AuthenticatedSession,
	req *controlv1.RotateNodeKeyRequest,
	send func(context.Context, *controlv1.ControllerMessage) error,
) error {
	rotator, ok := s.challengeHandler.(KeyRotator)
	if !ok {
		return status.Error(codes.FailedPrecondition, "key rotation unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, s.handshakeDeadline)
	defer cancel()
	self, err := rotator.RotateNodeKey(ctx, session, req)
	if err != nil {
		return publicStreamError(err)
	}
	if err := send(ctx, &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_RotateNodeKeyResponse{
		RotateNodeKeyResponse: &controlv1.RotateNodeKeyResponse{Self: self},
	}}); err != nil {
		return publicStreamError(err)
	}
	return nil
}
