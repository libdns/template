package openprovider

import "github.com/libdns/openprovider/client"

func equalRecord(a, b client.APIRecord) bool {
	return sameSet(a, b) && a.TTL == b.TTL && a.Prio == b.Prio && equalTarget(a.Type, a.Value, b.Value)
}

// reconcile reserves exact matches before pairing replacements within each RRset.
func reconcile(current, requested []client.APIRecord) client.RecordUpdates {
	var changes client.RecordUpdates
	used := make([]bool, len(current))
	var pending []client.APIRecord
	find := func(want client.APIRecord, match func(client.APIRecord, client.APIRecord) bool) int {
		for i, old := range current {
			if !used[i] && match(old, want) {
				used[i] = true
				return i
			}
		}
		return -1
	}
	for _, want := range requested {
		if find(want, equalRecord) < 0 {
			pending = append(pending, want)
		}
	}
	for _, want := range pending {
		if i := find(want, sameSet); i >= 0 {
			changes.Update = append(changes.Update, client.RecordUpdate{OriginalRecord: current[i], Record: want})
		} else {
			changes.Add = append(changes.Add, want)
		}
	}
	for i, old := range current {
		if used[i] {
			continue
		}
		for _, want := range requested {
			if sameSet(old, want) {
				changes.Remove = append(changes.Remove, old)
				break
			}
		}
	}
	return changes
}
