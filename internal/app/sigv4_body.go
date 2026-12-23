package app

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
)

// A SigV4 request with a body swap (a json_base64 or json location in an
// AWS JSON body: KMS Plaintext, Secrets Manager SecretBinary): the
// client's signature is checked against the body it sent, hashed with
// its placeholder, and the proxy's signs the body that goes out, so the
// payload hash changes with the swap. Where the client sent that hash
// (x-amz-content-sha256), it must be the hash of what it sent, and the
// header is rewritten to the new one; UNSIGNED-PAYLOAD stays as it is. A
// chunk-signed body is never JSON, and is refused. A coded body (gzip,
// br, zstd) is hashed as sent, coded; a swapped one goes out decoded
// without its Content-Encoding (applySwaps), so the proxy signs the
// decoded bytes, and a client that signed content-encoding is refused:
// the header its signature lists won't be there.

// takeSwaps takes the signing key and whether a body location is
// swapped from the request's swaps. A body swap in a body spooled to
// disk is refused: its hash would be checked against the file read
// whole into memory, past what a slot holds.
func (j *sigJob) takeSwaps(swaps []swap, body *reqBody) error {
	for _, sw := range swaps {
		switch {
		case sw.part == partSign && sw.secret.Name == j.key.SigV4.SecretKey:
			j.signer = sw.secret
		case sw.part == partBody:
			j.bodySwap = true
		}
	}
	switch {
	case j.signer == nil:
		return j.refuse("no signing key") // plan always pairs them
	case j.bodySwap && body != nil && body.spooled != nil:
		return j.refuse("a SigV4 body swap in a body past 32 MiB (spooled to disk)")
	}
	return nil
}

// settle is settlePayload, then checkSwappedBody.
func (j *sigJob) settle(w http.ResponseWriter, r *http.Request, body *reqBody) error {
	if err := j.settlePayload(w, r); err != nil {
		return err
	}
	return j.checkSwappedBody(r, body)
}

// checkSwappedBody holds a swapped body's declared payload hash to the
// body the client sent, as planRequest holds it (body.raw: coded or
// not), so nothing is read again.
func (j *sigJob) checkSwappedBody(r *http.Request, body *reqBody) error {
	if !j.bodySwap {
		return nil
	}
	if j.signsHeader("Content-Encoding") && len(contentCodings(r.Header)) > 0 {
		return j.refuse("SigV4 signs content-encoding, and a swapped body goes out decoded without it: send the body uncompressed, or leave content-encoding out of the signed headers")
	}
	switch {
	case j.payload == payloadUnsigned:
		return nil
	case !isSigHex(j.payload):
		return j.refuse("a chunk-signed SigV4 request can't have a body swap")
	}
	if body == nil || body.spooled != nil {
		return j.refuse("a SigV4 body swap in a body the proxy doesn't hold") // takeSwaps refuses a spooled one
	}
	if sum := sha256.Sum256(body.raw); hex.EncodeToString(sum[:]) != j.payload {
		return j.refuse("x-amz-content-sha256 isn't the hash of the body sent")
	}
	return nil
}

// hashSwappedBody sets the payload hash to that of out's (swapped) body,
// in the x-amz-content-sha256 header too when the client sent one, and a
// Content-Length header to its new length: both may be signed.
func (j *sigJob) hashSwappedBody(out *http.Request) error {
	if !j.bodySwap {
		return nil
	}
	if out.GetBody == nil {
		return errors.New("SigV4: a swapped body that can't be read again")
	}
	if _, ok := out.Header["Content-Length"]; ok {
		out.Header.Set("Content-Length", strconv.FormatInt(out.ContentLength, 10))
	}
	if j.payload == payloadUnsigned {
		return nil
	}
	rc, err := out.GetBody()
	if err != nil {
		return err
	}
	defer rc.Close()
	h := sha256.New()
	if _, err := io.Copy(h, rc); err != nil {
		return err
	}
	j.payload = hex.EncodeToString(h.Sum(nil))
	if _, ok := out.Header["X-Amz-Content-Sha256"]; ok {
		out.Header.Set("X-Amz-Content-Sha256", j.payload)
	}
	return nil
}
