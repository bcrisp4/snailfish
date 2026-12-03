package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"fmt"
	"math/big"

	"filippo.io/edwards25519"
)

// The composite signature of PROTOCOL.md 7.4.
const (
	compositeLabel = "snailfish.sig.v2"
	mldsaPkLen     = mldsa.MLDSA65PublicKeySize
	mldsaSigLen    = mldsa.MLDSA65SignatureSize
	compositePkLen = mldsaPkLen + ed25519.PublicKeySize
	compositeSigLn = mldsaSigLen + ed25519.SignatureSize
)

// The error codes of PROTOCOL.md 7.4: the first verify step that fails.
const (
	errLength    = "length"
	errKey       = "key"
	errSignature = "signature"
)

type compositeJ struct {
	Version int                 `json:"version"`
	Label   string              `json:"label"`
	Keys    []compositeKeyJ     `json:"keys"`
	Valid   []compositeValidJ   `json:"valid"`
	Invalid []compositeInvalidJ `json:"invalid"`
}

type compositeKeyJ struct {
	Name      string `json:"name"`
	MldsaSeed string `json:"mldsa_seed"`
	EdSeed    string `json:"ed_seed"`
	SignPk    string `json:"sign_pk"`
}

type compositeValidJ struct {
	Name string `json:"name"`
	Key  string `json:"key"`
	Msg  string `json:"msg"`
	Sig  string `json:"sig"`
}

type compositeInvalidJ struct {
	Name   string `json:"name"`
	SignPk string `json:"sign_pk"`
	Msg    string `json:"msg"`
	Sig    string `json:"sig"`
	Error  string `json:"error"`
}

type compositeKey struct {
	name      string
	mldsaSeed []byte
	edSeed    []byte
	mldsa     *mldsa.PrivateKey
	ed        ed25519.PrivateKey
}

func newCompositeKey(name string) (*compositeKey, error) {
	ms := sha(s("snailfish.vectors.composite." + name + ".mldsa"))
	es := sha(s("snailfish.vectors.composite." + name + ".ed25519"))
	return compositeKeyFromSeeds(name, ms, es)
}

func compositeKeyFromSeeds(name string, ms, es []byte) (*compositeKey, error) {
	m, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), ms)
	if err != nil {
		return nil, err
	}
	return &compositeKey{name: name, mldsaSeed: ms, edSeed: es, mldsa: m, ed: ed25519.NewKeyFromSeed(es)}, nil
}

func (k *compositeKey) public() []byte {
	return append(bytes.Clone(k.mldsa.PublicKey().Bytes()), k.ed.Public().(ed25519.PublicKey)...)
}

// mldsaSign is deterministic ML-DSA-65 with the context ctx (FIPS 204
// Algorithm 2 with rnd of 32 zero bytes).
func (k *compositeKey) mldsaSign(msg []byte, ctx string) ([]byte, error) {
	return k.mldsa.SignDeterministic(msg, &mldsa.Options{Context: ctx})
}

// sign is the deterministic composite signature of PROTOCOL.md 7.4.
func (k *compositeKey) sign(msg []byte) ([]byte, error) {
	ms, err := k.mldsaSign(msg, compositeLabel)
	if err != nil {
		return nil, err
	}
	return append(ms, ed25519.Sign(k.ed, frame(s(compositeLabel), msg))...), nil
}

// mustSign is sign for the fixed label. SignDeterministic fails only for a
// context over 255 bytes, so an error is a bug of the generator.
func (k *compositeKey) mustSign(msg []byte) []byte {
	sig, err := k.sign(msg)
	if err != nil {
		panic(err)
	}
	return sig
}

// verifySig reports whether sig is a valid composite signature (7.4).
func verifySig(pk, msg, sig []byte) bool { return compositeVerify(pk, msg, sig) == "" }

// compositeVerify is the verifier of PROTOCOL.md 7.4. It returns "" or the
// error code of the first step that fails.
func compositeVerify(pk, msg, sig []byte) string {
	if len(pk) != compositePkLen || len(sig) != compositeSigLn {
		return errLength
	}
	edPk := pk[mldsaPkLen:]
	if checkSignKey(edPk) != nil {
		return errKey
	}
	mpk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk[:mldsaPkLen])
	if err != nil {
		return errSignature
	}
	if mldsa.Verify(mpk, msg, sig[:mldsaSigLen], &mldsa.Options{Context: compositeLabel}) != nil {
		return errSignature
	}
	if !ed25519.Verify(edPk, frame(s(compositeLabel), msg), sig[mldsaSigLen:]) {
		return errSignature
	}
	return ""
}

// edOrderL is the order of the Ed25519 base point (RFC 8032 5.1).
var edOrderL, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

// nonCanonicalS returns sig with S replaced by S + L. The value is the same
// scalar, but RFC 8032 5.1.7 refuses S >= L.
func nonCanonicalS(sig []byte) []byte {
	out := bytes.Clone(sig)
	sBytes := out[len(out)-32:]
	le := make([]byte, 32)
	for i := range 32 {
		le[i] = sBytes[31-i]
	}
	v := new(big.Int).Add(new(big.Int).SetBytes(le), edOrderL)
	be := v.FillBytes(make([]byte, 32))
	for i := range 32 {
		sBytes[i] = be[31-i]
	}
	return out
}

// notAPoint returns the first 32-byte string 0x02.., 0x03.., ... that does
// not decode to a curve point.
func notAPoint() ([]byte, error) {
	for b := 2; b < 256; b++ {
		k := append([]byte{byte(b)}, make([]byte, 31)...)
		if _, err := new(edwards25519.Point).SetBytes(k); err != nil {
			return k, nil
		}
	}
	return nil, fmt.Errorf("no invalid point found")
}

func flipBit(b []byte, bit int) []byte {
	out := bytes.Clone(b)
	out[bit/8] ^= 1 << (bit % 8)
	return out
}

func buildComposite() (*compositeJ, error) {
	k1, err := newCompositeKey("k1")
	if err != nil {
		return nil, err
	}
	k2, err := newCompositeKey("k2")
	if err != nil {
		return nil, err
	}
	out := &compositeJ{Version: 1, Label: compositeLabel}
	for _, k := range []*compositeKey{k1, k2} {
		out.Keys = append(out.Keys, compositeKeyJ{k.name, hex.EncodeToString(k.mldsaSeed), hex.EncodeToString(k.edSeed), hex.EncodeToString(k.public())})
	}

	paeMsg := pae("snailfish.change.v2", s(`{"log":"l_00000000000000000000000000000000"}`))
	long := make([]byte, 0, 1024)
	for len(long) < 1000 {
		long = append(long, sha(append(s("long"), long...))...)
	}
	long = long[:1000]
	for _, c := range []struct {
		name string
		key  *compositeKey
		msg  []byte
	}{{"empty-message", k1, nil}, {"pae-message", k1, paeMsg}, {"long-message-k2", k2, long}} {
		sig, err := c.key.sign(c.msg)
		if err != nil {
			return nil, err
		}
		if e := compositeVerify(c.key.public(), c.msg, sig); e != "" {
			return nil, fmt.Errorf("valid case %s: %s", c.name, e)
		}
		out.Valid = append(out.Valid, compositeValidJ{c.name, c.key.name, hex.EncodeToString(c.msg), hex.EncodeToString(sig)})
	}

	// Each invalid case breaks one rule of the valid case pae-message.
	pk := k1.public()
	msg := paeMsg
	sig, err := k1.sign(msg)
	if err != nil {
		return nil, err
	}
	mSig, eSig := sig[:mldsaSigLen], sig[mldsaSigLen:]
	mPk, ePk := pk[:mldsaPkLen], pk[mldsaPkLen:]
	edOver := func(m []byte) []byte { return ed25519.Sign(k1.ed, m) }
	mldsaOver := func(m []byte, ctx string) ([]byte, error) { return k1.mldsaSign(m, ctx) }
	otherMsg := flipBit(msg, 0)
	mOther, err := mldsaOver(otherMsg, compositeLabel)
	if err != nil {
		return nil, err
	}
	mV1, err := mldsaOver(msg, "snailfish.sig.v1")
	if err != nil {
		return nil, err
	}
	mNoCtx, err := mldsaOver(msg, "")
	if err != nil {
		return nil, err
	}
	badPoint, err := notAPoint()
	if err != nil {
		return nil, err
	}
	// The last k = 6 bytes of an ML-DSA-65 signature are the hint counts. A
	// count above omega = 55 fails sigDecode (FIPS 204 Algorithm 21).
	badHint := bytes.Clone(mSig)
	for i := mldsaSigLen - 6; i < mldsaSigLen; i++ {
		badHint[i] = 0xff
	}
	k2Pk := k2.public()
	type inv struct {
		name        string
		pk, msg, sg []byte
		err         string
	}
	cases := []inv{
		{"pk-short", pk[:compositePkLen-1], msg, sig, errLength},
		{"pk-long", cat(pk, []byte{0}), msg, sig, errLength},
		{"pk-empty", nil, msg, sig, errLength},
		{"pk-mldsa-only", mPk, msg, sig, errLength},
		{"sig-short", pk, msg, sig[:compositeSigLn-1], errLength},
		{"sig-long", pk, msg, cat(sig, []byte{0}), errLength},
		{"sig-empty", pk, msg, nil, errLength},
		{"sig-ed25519-only", pk, msg, eSig, errLength},
		{"sig-mldsa-only", pk, msg, mSig, errLength},
		{"ed-pk-non-canonical", cat(mPk, nonCanonicalKey), msg, sig, errKey},
		{"ed-pk-small-order", cat(mPk, identityKey), msg, sig, errKey},
		{"ed-pk-not-a-point", cat(mPk, badPoint), msg, sig, errKey},
		{"mldsa-sig-bit-flip-c", pk, msg, cat(flipBit(mSig, 0), eSig), errSignature},
		{"mldsa-sig-bit-flip-z", pk, msg, cat(flipBit(mSig, 8*1000), eSig), errSignature},
		{"mldsa-sig-bad-hint", pk, msg, cat(badHint, eSig), errSignature},
		{"mldsa-sig-zero", pk, msg, cat(make([]byte, mldsaSigLen), eSig), errSignature},
		{"mldsa-sig-other-message", pk, msg, cat(mOther, eSig), errSignature},
		{"mldsa-ctx-v1", pk, msg, cat(mV1, eSig), errSignature},
		{"mldsa-ctx-empty", pk, msg, cat(mNoCtx, eSig), errSignature},
		{"ed-sig-bit-flip-r", pk, msg, cat(mSig, flipBit(eSig, 0)), errSignature},
		{"ed-sig-bit-flip-s", pk, msg, cat(mSig, flipBit(eSig, 8*40)), errSignature},
		{"ed-sig-s-non-canonical", pk, msg, cat(mSig, nonCanonicalS(eSig)), errSignature},
		{"ed-sig-other-message", pk, msg, cat(mSig, edOver(frame(s(compositeLabel), otherMsg))), errSignature},
		{"ed-sig-label-v1", pk, msg, cat(mSig, edOver(frame(s("snailfish.sig.v1"), msg))), errSignature},
		{"ed-sig-no-frame", pk, msg, cat(mSig, edOver(msg)), errSignature},
		{"mldsa-pk-other-key", cat(k2Pk[:mldsaPkLen], ePk), msg, sig, errSignature},
		{"ed-pk-other-key", cat(mPk, k2Pk[mldsaPkLen:]), msg, sig, errSignature},
		{"message-bit-flip", pk, otherMsg, sig, errSignature},
		{"message-empty", pk, nil, sig, errSignature},
	}
	for _, c := range cases {
		if e := compositeVerify(c.pk, c.msg, c.sg); e != c.err {
			return nil, fmt.Errorf("invalid case %s: got %q, want %q", c.name, e, c.err)
		}
		out.Invalid = append(out.Invalid, compositeInvalidJ{c.name, hex.EncodeToString(c.pk), hex.EncodeToString(c.msg), hex.EncodeToString(c.sg), c.err})
	}
	return out, nil
}

// checkComposite verifies each case of a composite.json file again with the Go
// verifier, independent of the rebuild.
func checkComposite(c *compositeJ) error {
	keys := map[string][]byte{}
	for _, k := range c.Keys {
		ms, err := hex.DecodeString(k.MldsaSeed)
		if err != nil {
			return err
		}
		es, err := hex.DecodeString(k.EdSeed)
		if err != nil {
			return err
		}
		m, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), ms)
		if err != nil {
			return err
		}
		pk := append(bytes.Clone(m.PublicKey().Bytes()), ed25519.NewKeyFromSeed(es).Public().(ed25519.PublicKey)...)
		if hex.EncodeToString(pk) != k.SignPk {
			return fmt.Errorf("composite key %s: sign_pk does not match the seeds", k.Name)
		}
		keys[k.Name] = pk
	}
	dec := func(name, h string) ([]byte, error) {
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("composite case %s: %w", name, err)
		}
		return b, nil
	}
	for _, v := range c.Valid {
		pk, ok := keys[v.Key]
		if !ok {
			return fmt.Errorf("composite case %s: unknown key %s", v.Name, v.Key)
		}
		msg, err := dec(v.Name, v.Msg)
		if err != nil {
			return err
		}
		sig, err := dec(v.Name, v.Sig)
		if err != nil {
			return err
		}
		if e := compositeVerify(pk, msg, sig); e != "" {
			return fmt.Errorf("composite case %s: %s", v.Name, e)
		}
	}
	for _, v := range c.Invalid {
		pk, err := dec(v.Name, v.SignPk)
		if err != nil {
			return err
		}
		msg, err := dec(v.Name, v.Msg)
		if err != nil {
			return err
		}
		sig, err := dec(v.Name, v.Sig)
		if err != nil {
			return err
		}
		if e := compositeVerify(pk, msg, sig); e != v.Error {
			return fmt.Errorf("composite case %s: got %q, want %q", v.Name, e, v.Error)
		}
	}
	return nil
}
