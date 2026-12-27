package main

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/zed378/zedhub/internal/controller/policy"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// publishPolicy runs the same store call as the management API, without the
// account, TOTP and session that the API needs. The publisher ID is synthetic.
func publishPolicy(ctx context.Context, dbPath, network, policyPath string) (err error) {
	if dbPath == "" || policyPath == "" {
		return errors.New("publish-policy requires -db and -policy-file")
	}
	networkID, err := store.ParseID(network)
	if err != nil {
		return err
	}
	// #nosec G304 -- path given by the lab script.
	f, err := os.Open(policyPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	document, err := io.ReadAll(io.LimitReader(f, policy.MaxBytes+1))
	if err != nil {
		return err
	}
	repo, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, repo.Close()) }()
	documentID, err := store.NewID()
	if err != nil {
		return err
	}
	userID, err := store.NewID()
	if err != nil {
		return err
	}
	_, err = repo.PublishPolicy(ctx, store.PublishPolicyParams{
		NetworkID: networkID, DocumentID: documentID, Document: document,
		UserID: userID, Actor: "lab", NowUnix: time.Now().Unix(),
	})
	return err
}
