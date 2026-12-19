package audit

// hashtx.go — conditional tx payload extension: Record ↔ hash payload and
// record readback parsing. The 6-part base segment reuses ComputeEntryHash
// byte for byte; the tx segment is appended only when TxID is non-empty.

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

// payloadFor assembles the hash payload bytes of r.
//
// Base = timestamp+identity+tool+args_str+outcome+prev_hash (the same 6-part
// concatenation as ComputeEntryHash); a non-empty TxID appends the three extra
// parts tx_id + strconv.Itoa(tx_step) + tx_prev_hash. For non-tx records the
// result is byte-identical to the 6-arg path's concatenation, so the genesis
// golden hash is unaffected by this extension (the emitter criterion is the
// same source as toValue's setIfNonEmpty).
func payloadFor(r Record) []byte {
	payload := r.Timestamp + r.Identity + r.Tool + r.Args.ArgsString() + r.Outcome + r.PrevHash
	if r.TxID != "" {
		payload += r.TxID + strconv.Itoa(r.TxStep) + r.TxPrevHash
	}
	return []byte(payload)
}

// ComputeEntryHashRecord is the Record-shaped superset of ComputeEntryHash:
// entry_hash = SHA-256(payloadFor(r)) as lowercase hex.
// Non-tx records (TxID == "") must produce the same digest as the 6-arg path
// (pinned by tx_test.go).
func ComputeEntryHashRecord(r Record) string {
	sum := sha256.Sum256(payloadFor(r))
	return hex.EncodeToString(sum[:])
}

// recordFromValue restores the parsed object value into a full Record
// (including the optional tx keys). A missing or mistyped required field, or a
// non-integer tx_step on an in-tx line, yields ok=false (treated as corrupt).
//
// Shared by lastNonTxRecord's backtracking, Verify's in-tx hash dispatch and
// the golden-bytes guard test; a missing tx_prev_hash restores as the empty
// string (the mirror image of setIfNonEmpty suppressing empty strings).
func recordFromValue(v *Value) (Record, bool) {
	if v == nil || !v.IsObject() {
		return Record{}, false
	}
	ts, ok1 := v.LookupString("timestamp")
	id, ok2 := v.LookupString("identity")
	tool, ok3 := v.LookupString("tool")
	args, ok4 := v.Lookup("args")
	pv, ok5 := v.LookupString("policy_version")
	oc, ok6 := v.LookupString("outcome")
	ph, ok7 := v.LookupString("prev_hash")
	eh, ok8 := v.LookupString("entry_hash")
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8) {
		return Record{}, false
	}
	rec := Record{
		Timestamp: ts, Identity: id, Tool: tool, Args: args,
		PolicyVersion: pv, Outcome: oc, PrevHash: ph, EntryHash: eh,
	}
	if txid, ok := v.LookupString("tx_id"); ok && txid != "" {
		rec.TxID = txid
		sv, ok := v.Lookup("tx_step")
		if !ok || sv == nil || sv.kind != kindNumber {
			return Record{}, false
		}
		n, err := strconv.ParseInt(sv.text, 10, 64)
		if err != nil {
			return Record{}, false
		}
		rec.TxStep = int(n)
		rec.TxPrevHash, _ = v.LookupString("tx_prev_hash")
	}
	return rec, true
}
