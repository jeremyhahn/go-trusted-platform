// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package dns

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
)

var (
	macros = map[string]string{
		"PUBLIC_IPv4":    "",
		"PUBLIC_IPv6":    "",
		"PRIVATE_IPv4":   "",
		"PRIVATE_IPv6":   "",
		"HOSTNAME":       "",
		"PUBLIC_DOMAIN":  "",
		"PRIVATE_DOMAIN": "",
		"PUBLIC_FQDN":    "",
		"PRIVATE_FQDN":   "",
	}

	ErrMacroNotFound = errors.New("dns: macro not found")

	// ErrHostnameLookup reports that the local hostname, which the HOSTNAME
	// and *_FQDN macros expand to, could not be read.
	ErrHostnameLookup = errors.New("dns: unable to get the local hostname")

	// lookupHostname reads the local hostname; tests replace it.
	lookupHostname = os.Hostname
)

func setupMacros() error {

	hostname, err := lookupHostname()
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrHostnameLookup, Cause: err}
	}

	macros["PRIVATE_IPv4"] = Configuration.PrivateIPv4
	macros["PRIVATE_IPv6"] = Configuration.PrivateIPv6
	macros["PUBLIC_IPv4"] = Configuration.PublicIPv4
	macros["PUBLIC_IPv6"] = Configuration.PublicIPv6
	macros["PREFERRED_IP"] = util.PreferredIPv4().String()
	macros["HOSTNAME"] = hostname

	if Configuration.PublicServer != nil {
		macros["PUBLIC_DOMAIN"] = Configuration.PublicServer.Zone.Name
		macros["PUBLIC_FQDN"] = fmt.Sprintf("%s.%s",
			hostname, Configuration.PublicServer.Zone.Name)
	}
	if Configuration.InternalServer != nil {
		macros["PRIVATE_DOMAIN"] = Configuration.InternalServer.Zone.Name
		macros["PRIVATE_FQDN"] = fmt.Sprintf("%s.%s",
			hostname, Configuration.InternalServer.Zone.Name)
	}
	return nil
}

func ExpandVar(env string) string {
	re := regexp.MustCompile(`\$\{([^}]+)\}`)

	// Replace all macro references in the string
	result := re.ReplaceAllStringFunc(env, func(match string) string {
		submatch := re.FindStringSubmatch(match)
		if len(submatch) == 2 {
			return macros[submatch[1]]
		}
		return match
	})

	return result
}

func Expand(zone *entities.Zone) error {

	for _, record := range zone.RecordSet.ARecords {
		// record.Value = os.ExpandVar(record.Value) - support os env vars?
		record.Name = ExpandVar(record.Name)
		record.Value = ExpandVar(record.Value)
	}

	for _, record := range zone.RecordSet.AAAARecords {
		record.Name = ExpandVar(record.Name)
		record.Value = ExpandVar(record.Value)
	}

	for _, record := range zone.RecordSet.CNAMERecords {
		record.Name = ExpandVar(record.Name)
		record.Value = ExpandVar(record.Value)
	}

	for _, record := range zone.RecordSet.MXRecords {
		record.Name = ExpandVar(record.Name)
		record.Value = ExpandVar(record.Value)
	}

	for _, record := range zone.RecordSet.NSRecords {
		record.Name = ExpandVar(record.Name)
		record.Value = ExpandVar(record.Value)
	}

	for _, record := range zone.RecordSet.SRVRecords {
		record.Name = ExpandVar(record.Name)
		record.Target = ExpandVar(record.Target)
	}

	for _, record := range zone.RecordSet.TXTRecords {
		record.Name = ExpandVar(record.Name)
		record.Value = ExpandVar(record.Value)
	}

	return nil
}

// dropUnresolvedAddressRecords removes A and AAAA records whose address is
// empty after macro expansion. A template address such as ${PUBLIC_IPv4}
// expands to "" when no public address is configured (the outside lookup is
// opt-in); signing such a record would make the DNSSEC type bitmap claim an
// address record that resolves to nothing.
func dropUnresolvedAddressRecords(zone *entities.Zone) {
	// Fresh slices: the zone may share its backing arrays with the configured
	// template, which must not be rewritten in place.
	aRecords := make([]*entities.ARecord, 0, len(zone.RecordSet.ARecords))
	for _, record := range zone.RecordSet.ARecords {
		if record == nil {
			continue
		}
		if record.Value == "" {
			log.Warningf("Zone %s: dropping A record %q, its address is not configured", zone.Name, record.Name)
			addPendingAddressRecord(zone, pendingAddressKey("A", record.Name))
			continue
		}
		aRecords = append(aRecords, record)
	}
	zone.RecordSet.ARecords = aRecords

	aaaaRecords := make([]*entities.AAAARecord, 0, len(zone.RecordSet.AAAARecords))
	for _, record := range zone.RecordSet.AAAARecords {
		if record == nil {
			continue
		}
		if record.Value == "" {
			log.Warningf("Zone %s: dropping AAAA record %q, its address is not configured", zone.Name, record.Name)
			addPendingAddressRecord(zone, pendingAddressKey("AAAA", record.Name))
			continue
		}
		aaaaRecords = append(aaaaRecords, record)
	}
	zone.RecordSet.AAAARecords = aaaaRecords
}

// pendingAddressKey names a held-back address record in
// Zone.PendingAddressRecords.
func pendingAddressKey(recordType, name string) string {
	return recordType + "/" + name
}

// addPendingAddressRecord records key in zone.PendingAddressRecords once.
// It builds a fresh slice so a template sharing the backing array is never
// rewritten.
func addPendingAddressRecord(zone *entities.Zone, key string) {
	if slices.Contains(zone.PendingAddressRecords, key) {
		return
	}
	pending := make([]string, 0, len(zone.PendingAddressRecords)+1)
	pending = append(pending, zone.PendingAddressRecords...)
	zone.PendingAddressRecords = append(pending, key)
}

// removePendingAddressRecord drops key from zone.PendingAddressRecords.
func removePendingAddressRecord(zone *entities.Zone, key string) {
	pending := make([]string, 0, len(zone.PendingAddressRecords))
	for _, k := range zone.PendingAddressRecords {
		if k != key {
			pending = append(pending, k)
		}
	}
	if len(pending) == 0 {
		pending = nil
	}
	zone.PendingAddressRecords = pending
}

// clearPendingAddressRecords drops the pending template entries an operator
// record mutation takes over: an A add or delete clears the owner's A entry,
// AAAA its AAAA entry, and a CNAME both, since a CNAME takes the name over.
// Owners compare by canonical name, so "www", "WWW" and "www.zone." match.
// Other record types leave the list alone.
func clearPendingAddressRecords(zone *entities.Zone, recordType, name string) {
	var types []string
	switch recordType {
	case "A", "AAAA":
		types = []string{recordType}
	case "CNAME":
		types = []string{"A", "AAAA"}
	default:
		return
	}
	owner := ownerKey(name, zone.Name)
	pending := make([]string, 0, len(zone.PendingAddressRecords))
	for _, k := range zone.PendingAddressRecords {
		if pendingKeyMatches(k, types, owner, zone.Name) {
			continue
		}
		pending = append(pending, k)
	}
	if len(pending) == 0 {
		pending = nil
	}
	zone.PendingAddressRecords = pending
}

// pendingKeyMatches reports whether the pending key "<T>/<n>" has one of
// types and an owner whose canonical name is owner.
// ClearPendingAddressRecords drops from zone.PendingAddressRecords the
// template entries an operator mutation of recordType ("A", "AAAA" or
// "CNAME") at name supersedes, so a restart never restores them. Transports
// that mutate a zone directly (the gRPC, REST and QUIC record handlers) call
// it before Save; other record types leave the list unchanged.
func ClearPendingAddressRecords(zone *entities.Zone, recordType, name string) {
	if zone == nil {
		return
	}
	clearPendingAddressRecords(zone, recordType, name)
}

func pendingKeyMatches(key string, types []string, owner, zoneName string) bool {
	t, n, ok := strings.Cut(key, "/")
	if !ok {
		return false
	}
	for _, want := range types {
		if t == want {
			return ownerKey(n, zoneName) == owner
		}
	}
	return false
}

// restorePublicAddressRecords appends to an existing zone the template's
// public address records (A records whose value uses ${PUBLIC_IPv4}, AAAA
// records whose value uses ${PUBLIC_IPv6}) that a first boot with no public
// address held back, as listed in existing.PendingAddressRecords. A record
// the operator deleted is not pending and never comes back. Each pending
// record whose address is now configured leaves the pending list: it is
// restored, unless the name now has a CNAME (an address record beside it
// would make the zone invalid) or already has a record of that type.
// Records already in the stored zone are never rewritten or removed, and a
// record whose address is still not configured stays pending. It reports
// whether any record was added; the caller compares the pending list to
// learn whether it changed.
func restorePublicAddressRecords(existing *entities.Zone, template entities.Zone) bool {
	if existing == nil || len(existing.PendingAddressRecords) == 0 {
		return false
	}
	restored := false

	hasCNAME := make(map[string]bool, len(existing.RecordSet.CNAMERecords))
	for _, rec := range existing.RecordSet.CNAMERecords {
		if rec != nil {
			hasCNAME[ownerKey(rec.Name, existing.Name)] = true
		}
	}

	hasA := make(map[string]bool, len(existing.RecordSet.ARecords))
	for _, rec := range existing.RecordSet.ARecords {
		if rec != nil {
			hasA[ownerKey(rec.Name, existing.Name)] = true
		}
	}
	for _, rec := range template.RecordSet.ARecords {
		if rec == nil || !strings.Contains(rec.Value, "${PUBLIC_IPv4}") {
			continue
		}
		r := *rec
		r.Name = ExpandVar(r.Name)
		r.Value = ExpandVar(r.Value)
		key := pendingAddressKey("A", r.Name)
		if r.Value == "" || !slices.Contains(existing.PendingAddressRecords, key) {
			continue
		}
		// The record is no longer held back: it is restored now, or the
		// operator has since given the name a CNAME or an A record.
		removePendingAddressRecord(existing, key)
		if hasCNAME[ownerKey(r.Name, existing.Name)] {
			log.Infof("Zone %s: not restoring A record %q, the name now has a CNAME", existing.Name, r.Name)
			continue
		}
		if hasA[ownerKey(r.Name, existing.Name)] {
			continue
		}
		existing.RecordSet.ARecords = append(existing.RecordSet.ARecords, &r)
		hasA[ownerKey(r.Name, existing.Name)] = true
		restored = true
		log.Infof("Zone %s: restoring A record %q, its public address is now configured", existing.Name, r.Name)
	}

	hasAAAA := make(map[string]bool, len(existing.RecordSet.AAAARecords))
	for _, rec := range existing.RecordSet.AAAARecords {
		if rec != nil {
			hasAAAA[ownerKey(rec.Name, existing.Name)] = true
		}
	}
	for _, rec := range template.RecordSet.AAAARecords {
		if rec == nil || !strings.Contains(rec.Value, "${PUBLIC_IPv6}") {
			continue
		}
		r := *rec
		r.Name = ExpandVar(r.Name)
		r.Value = ExpandVar(r.Value)
		key := pendingAddressKey("AAAA", r.Name)
		if r.Value == "" || !slices.Contains(existing.PendingAddressRecords, key) {
			continue
		}
		removePendingAddressRecord(existing, key)
		if hasCNAME[ownerKey(r.Name, existing.Name)] {
			log.Infof("Zone %s: not restoring AAAA record %q, the name now has a CNAME", existing.Name, r.Name)
			continue
		}
		if hasAAAA[ownerKey(r.Name, existing.Name)] {
			continue
		}
		existing.RecordSet.AAAARecords = append(existing.RecordSet.AAAARecords, &r)
		hasAAAA[ownerKey(r.Name, existing.Name)] = true
		restored = true
		log.Infof("Zone %s: restoring AAAA record %q, its public address is now configured", existing.Name, r.Name)
	}

	return restored
}
