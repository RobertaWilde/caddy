// Copyright 2015 Matthew Holt and The Caddy Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package caddytls

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
)

// SNISubjectMapping binds a server name to the exact set of client
// certificate subject distinguished names that may be used with it.
//
// SNI matching is case-insensitive, as required for DNS names, but it
// is otherwise exact: wildcard and placeholder server names are not
// accepted. Subject matching is byte-for-byte after trimming outer
// whitespace; in particular, the common name is not matched by itself.
type SNISubjectMapping struct {
	// SNI is the exact server name from the TLS ClientHello.
	SNI string `json:"sni,omitempty"`

	// Subjects is the set of exact client certificate Subject strings
	// allowed for this SNI, as returned by x509.Certificate.Subject.String().
	Subjects []string `json:"subjects,omitempty"`
}

// SNISubjectMappings is the configuration form of the SNI subject mapping
// table. In JSON it accepts either an array of mappings or an object whose
// keys are SNIs and whose values are subject strings or arrays of strings.
type SNISubjectMappings []SNISubjectMapping

// UnmarshalJSON accepts both the array and object configuration forms.
func (m *SNISubjectMappings) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		*m = nil
		return nil
	}
	switch data[0] {
	case '[':
		var mappings []SNISubjectMapping
		if err := json.Unmarshal(data, &mappings); err != nil {
			return err
		}
		*m = mappings
		return nil
	case '{':
		var bySNI map[string]json.RawMessage
		if err := json.Unmarshal(data, &bySNI); err != nil {
			return err
		}
		sinis := make([]string, 0, len(bySNI))
		for sni := range bySNI {
			sinis = append(sinis, sni)
		}
		sort.Strings(sinis)
		mappings := make(SNISubjectMappings, 0, len(sinis))
		for _, sni := range sinis {
			var subjects []string
			if err := json.Unmarshal(bySNI[sni], &subjects); err != nil {
				var subject string
				if err := json.Unmarshal(bySNI[sni], &subject); err != nil {
					return fmt.Errorf("SNI subject mapping for %q must be a string or an array of strings", sni)
				}
				subjects = []string{subject}
			}
			mappings = append(mappings, SNISubjectMapping{SNI: sni, Subjects: subjects})
		}
		*m = mappings
		return nil
	default:
		return fmt.Errorf("SNI subject mappings must be an array or object")
	}
}

// SNISubjectMappingTable is a concurrency-safe lookup table for SNI to
// client certificate subject mappings. Updates replace the complete table
// with a new immutable snapshot, so a handshake always observes one
// consistent version of the mappings.
type SNISubjectMappingTable struct {
	snapshot atomic.Pointer[sniSubjectMappingSnapshot]
}

type sniSubjectMappingSnapshot struct {
	subjectsBySNI map[string]map[string]struct{}
}

// NewSNISubjectMappingTable creates a mapping table from mappings.
func NewSNISubjectMappingTable(mappings []SNISubjectMapping) (*SNISubjectMappingTable, error) {
	table := new(SNISubjectMappingTable)
	if err := table.Replace(mappings); err != nil {
		return nil, err
	}
	return table, nil
}

// Replace atomically replaces all mappings in the table. Existing handshakes
// may finish with the previous snapshot; subsequent handshakes use the new one.
func (t *SNISubjectMappingTable) Replace(mappings []SNISubjectMapping) error {
	subjectsBySNI := make(map[string]map[string]struct{}, len(mappings))
	for i, mapping := range mappings {
		sni := strings.TrimSpace(mapping.SNI)
		if sni == "" {
			return fmt.Errorf("SNI subject mapping %d has an empty SNI", i)
		}
		if strings.ContainsAny(sni, "*{}") {
			return fmt.Errorf("SNI subject mapping for %q is not exact: wildcards and placeholders are not supported", sni)
		}
		if len(mapping.Subjects) == 0 {
			return fmt.Errorf("SNI subject mapping for %q has no subjects", sni)
		}
		sni = asciiServerNameForMatch(sni)

		subjects := subjectsBySNI[sni]
		if subjects == nil {
			subjects = make(map[string]struct{})
			subjectsBySNI[sni] = subjects
		}
		for _, rawSubject := range mapping.Subjects {
			subject := strings.TrimSpace(rawSubject)
			if subject == "" {
				return fmt.Errorf("SNI subject mapping for %q has an empty subject", sni)
			}
			subjects[subject] = struct{}{}
		}
	}
	t.snapshot.Store(&sniSubjectMappingSnapshot{subjectsBySNI: subjectsBySNI})
	return nil
}

// AllowedSubject reports whether subject is allowed for sni in the current
// snapshot of the table. SNI matching is case-insensitive; subject matching
// is exact. An empty SNI or subject never matches.
func (t *SNISubjectMappingTable) AllowedSubject(sni, subject string) bool {
	if t == nil || sni == "" || subject == "" {
		return false
	}
	snapshot := t.snapshot.Load()
	if snapshot == nil {
		return false
	}
	subjects, ok := snapshot.subjectsBySNI[asciiServerNameForMatch(sni)]
	if !ok {
		return false
	}
	_, ok = subjects[subject]
	return ok
}

func (clientauth *ClientAuthentication) compileSNISubjectMappings() error {
	if clientauth.SNISubjectMappings == nil {
		clientauth.subjectMappings = nil
		return nil
	}
	table, err := NewSNISubjectMappingTable(clientauth.SNISubjectMappings)
	if err != nil {
		return fmt.Errorf("invalid SNI subject mappings: %v", err)
	}
	clientauth.subjectMappings = table
	return nil
}

// ReplaceSNISubjectMappings atomically replaces the active SNI subject
// mappings. It is safe to call while handshakes are in progress. The
// client authentication configuration must have been provisioned first.
func (clientauth *ClientAuthentication) ReplaceSNISubjectMappings(mappings []SNISubjectMapping) error {
	if clientauth.subjectMappings == nil {
		return fmt.Errorf("SNI subject mappings are not provisioned")
	}
	if err := clientauth.subjectMappings.Replace(mappings); err != nil {
		return fmt.Errorf("invalid SNI subject mappings: %v", err)
	}
	return nil
}
