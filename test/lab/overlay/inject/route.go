package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// subnetRoute runs the same store calls as the management API, without the
// account and session that the API needs. The administrator ID is synthetic.
// It prints "node prefix state" for each route, or "conflict" for a refusal.
func subnetRoute(ctx context.Context, dbPath, network, action, node, prefix string, out io.Writer) (err error) {
	if dbPath == "" {
		return errors.New("subnet-route requires -db")
	}
	networkID, err := store.ParseID(network)
	if err != nil {
		return err
	}
	repo, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, repo.Close()) }()
	page, err := repo.ListSubnetRoutes(ctx, networkID, store.SubnetRouteFilter{}, store.PageRequest{Limit: 100})
	if err != nil {
		return err
	}
	run := repo.ApproveSubnetRoute
	switch action {
	case "list":
		for _, r := range page.Items {
			if _, err := fmt.Fprintln(out, r.NodeID, r.Prefix, r.State); err != nil {
				return err
			}
		}
		return nil
	case "approve":
	case "revoke":
		run = repo.RevokeSubnetRoute
	default:
		return errors.New("invalid -action")
	}
	for _, r := range page.Items {
		if r.NodeID.String() != node || r.Prefix.String() != prefix {
			continue
		}
		userID, err := store.NewID()
		if err != nil {
			return err
		}
		done, err := run(ctx, store.SubnetRouteActionParams{
			NetworkID: networkID, RouteID: r.RouteID, ActorID: userID, NowUnix: time.Now().Unix(),
			Audit: store.AuditInput{Actor: "lab", Action: "route." + action, TargetType: "subnet_route", TargetID: &r.RouteID, Outcome: "success",
				MetadataJSON: "{}", OccurredAt: time.Now().Unix()},
		})
		if errors.Is(err, store.ErrSubnetRouteConflict) {
			_, err = fmt.Fprintln(out, "conflict")
			return err
		}
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, done.NodeID, done.Prefix, done.State)
		return err
	}
	return errors.New("no such route")
}
