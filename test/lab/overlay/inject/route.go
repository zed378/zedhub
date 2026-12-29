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

// subnetRoute approves and revokes subnet routes, and with exits the prefixes of
// exit nodes. It runs the same store calls as the management API, without the
// account and session that the API needs. The administrator ID is synthetic.
// It prints "node prefix state" for each route, or "conflict" for a refusal.
func subnetRoute(ctx context.Context, exits bool, dbPath, network, action, node, prefix string, out io.Writer) (err error) {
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
	list, approve, revoke, kind := repo.ListSubnetRoutes, repo.ApproveSubnetRoute, repo.RevokeSubnetRoute, "route"
	if exits {
		list, approve, revoke, kind = repo.ListExits, repo.ApproveExit, repo.RevokeExit, "exit"
	}
	page, err := list(ctx, networkID, store.SubnetRouteFilter{}, store.PageRequest{Limit: 100})
	if err != nil {
		return err
	}
	run := approve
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
		run = revoke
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
			Audit: store.AuditInput{Actor: "lab", Action: kind + "." + action, TargetType: map[bool]string{false: "subnet_route", true: "exit_route"}[exits], TargetID: &r.RouteID, Outcome: "success",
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
