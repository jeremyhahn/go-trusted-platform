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
			continue
		}
		aaaaRecords = append(aaaaRecords, record)
	}
	zone.RecordSet.AAAARecords = aaaaRecords
}

// restorePublicAddressRecords appends to an existing zone the template's
// public address records (A records whose value uses ${PUBLIC_IPv4}, AAAA
// records whose value uses ${PUBLIC_IPv6}) that the stored zone lacks, for
// example because a first boot with no public address dropped them. Records
// already in the stored zone are never rewritten or removed, and a record
// whose address is still not configured is skipped. It reports whether any
// record was added.
func restorePublicAddressRecords(existing *entities.Zone, template entities.Zone) bool {
	if existing == nil {
		return false
	}
	restored := false

	hasA := make(map[string]bool, len(existing.RecordSet.ARecords))
	for _, rec := range existing.RecordSet.ARecords {
		if rec != nil {
			hasA[rec.Name] = true
		}
	}
	for _, rec := range template.RecordSet.ARecords {
		if rec == nil || !strings.Contains(rec.Value, "${PUBLIC_IPv4}") {
			continue
		}
		r := *rec
		r.Name = ExpandVar(r.Name)
		r.Value = ExpandVar(r.Value)
		if r.Value == "" || hasA[r.Name] {
			continue
		}
		existing.RecordSet.ARecords = append(existing.RecordSet.ARecords, &r)
		hasA[r.Name] = true
		restored = true
		log.Infof("Zone %s: restoring A record %q, its public address is now configured", existing.Name, r.Name)
	}

	hasAAAA := make(map[string]bool, len(existing.RecordSet.AAAARecords))
	for _, rec := range existing.RecordSet.AAAARecords {
		if rec != nil {
			hasAAAA[rec.Name] = true
		}
	}
	for _, rec := range template.RecordSet.AAAARecords {
		if rec == nil || !strings.Contains(rec.Value, "${PUBLIC_IPv6}") {
			continue
		}
		r := *rec
		r.Name = ExpandVar(r.Name)
		r.Value = ExpandVar(r.Value)
		if r.Value == "" || hasAAAA[r.Name] {
			continue
		}
		existing.RecordSet.AAAARecords = append(existing.RecordSet.AAAARecords, &r)
		hasAAAA[r.Name] = true
		restored = true
		log.Infof("Zone %s: restoring AAAA record %q, its public address is now configured", existing.Name, r.Name)
	}

	return restored
}
