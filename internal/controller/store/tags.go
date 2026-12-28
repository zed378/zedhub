package store

import (
	"errors"
	"fmt"
)

// Failures of tag and owner operations (P3-08, ADR-205).
var (
	// ErrUnknownTag means that a request names a tag that the network does not have.
	ErrUnknownTag = errors.New("unknown tag")
	// ErrTagInUse refuses to delete a tag that a node or a usable pre-auth key carries.
	ErrTagInUse = errors.New("the tag is in use")
	// ErrTagLimit bounds the tags of one network (AB-04).
	ErrTagLimit = errors.New("too many tags in this network")
	// ErrNodeTagged refuses an owner for a node with tags.
	ErrNodeTagged = errors.New("a node with tags has no owner")
)

const (
	// KeyExpiryMarginSeconds ends the use of a node key before its expiry, to
	// allow for clocks that differ (initial value, ADR-045).
	KeyExpiryMarginSeconds = int64(5 * 60)

	// Limits of tags, initial values.
	MaxTagsPerNetwork = 128
	MaxTagsPerNode    = 16
	MaxTagNameLen     = 32

	// NodeTagsChangeKind is the netmap_outbox change_kind of a change of node tags.
	NodeTagsChangeKind = "node.tags.updated"
	// NodeOwnerChangeKind marks a node that got or lost its owner.
	NodeOwnerChangeKind = "node.owner.updated"

	// AuditActionNodeExpire is written for an expired key and for a forced expiry.
	AuditActionNodeExpire = "node.expire"
	// AuditActorKeyExpiry is the actor when a key reached its end.
	AuditActorKeyExpiry = "system:key-expiry"
)

// Usable reports whether the key still counts at nowUnix (ADR-045).
func (k NodePublicKey) Usable(nowUnix int64) bool {
	return k.ExpiresAt > KeyExpiryMarginSeconds && k.ExpiresAt-KeyExpiryMarginSeconds > nowUnix
}

// NodeTag is a tag of one network. Policies name it by its ID, so a new name
// changes no rule (ADR-197). It is not the Tag of If-Match.
type NodeTag struct {
	TagID     ID
	NetworkID ID
	Name      string
	CreatedAt int64
	UpdatedAt int64
}

// Tag identifies the content for If-Match.
func (t NodeTag) Tag() Tag { return tagOf("node-tag", t) }

// ValidateTagName accepts lower-case names that start with a letter.
func ValidateTagName(name string) error {
	if name == "" || len(name) > MaxTagNameLen {
		return fmt.Errorf("%w: invalid tag name", ErrInvalidInput)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (i == 0 || ((c < '0' || c > '9') && c != '-')) {
			return fmt.Errorf("%w: invalid tag name", ErrInvalidInput)
		}
	}
	return nil
}

// CreateTagParams describes a new tag.
type CreateTagParams struct {
	TagID     ID
	NetworkID ID
	Name      string
	NowUnix   int64
	Audit     AuditInput
}

// RenameTagParams gives a tag another name.
type RenameTagParams struct {
	NetworkID ID
	TagID     ID
	Name      string
	NowUnix   int64
	Audit     AuditInput
}

// DeleteTagParams removes a tag that nothing carries.
type DeleteTagParams struct {
	NetworkID ID
	TagID     ID
	NowUnix   int64
	Audit     AuditInput
}

// SetNodeTagsParams replaces all tags of a node. Any tag takes the owner away.
type SetNodeTagsParams struct {
	NetworkID ID
	NodeID    ID
	TagIDs    []ID
	NowUnix   int64
	Audit     AuditInput
}

// SetNodeOwnerParams gives a node without owner and tags to an account. Only a
// host command does this (ADR-205).
type SetNodeOwnerParams struct {
	NetworkID ID
	NodeID    ID
	UserID    ID
	NowUnix   int64
	Audit     AuditInput
}
