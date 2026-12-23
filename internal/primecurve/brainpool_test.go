package primecurve

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gmrtd/gmrtd/oid"
)

func TestBrainpoolKnownAnswers(t *testing.T) {
	testCases := []knownAnswer{
		{
			name:  "brainpoolP256r1 (RFC 7027 appendix A)",
			curve: BrainpoolP256r1(),
			dA:    "81DB1EE100150FF2EA338D708271BE38300CB54241D79950F77B063039804F1D",
			xA:    "44106E913F92BC02A1705D9953A8414DB95E1AAA49E81D9E85F929A8E3100BE5",
			yA:    "8AB4846F11CACCB73CE49CBDD120F5A900A69FD32C272223F789EF10EB089BDC",
			dB:    "55E40BC41E37E3E2AD25C3C6654511FFA8474A91A0032087593852D3E7D76BD3",
			xB:    "8D2D688C6CF93E1160AD04CC4429117DC2C41825E1E9FCA0ADDD34E6F1B39F7B",
			yB:    "990C57520812BE512641E47034832106BC7D3E8DD0E4C7F1136D7006547CEC6A",
			xZ:    "89AFC39D41D3B327814B80940B042590F96556EC91E6AE7939BCE31F3A18BF2B",
			yZ:    "49C27868F4ECA2179BFD7D59B1E3BF34C1DBDE61AE12931648F43E59632504DE",
		},
		{
			name:  "brainpoolP384r1 (RFC 7027 appendix A)",
			curve: BrainpoolP384r1(),
			dA:    "1E20F5E048A5886F1F157C74E91BDE2B98C8B52D58E5003D57053FC4B0BD65D6F15EB5D1EE1610DF870795143627D042",
			xA:    "68B665DD91C195800650CDD363C625F4E742E8134667B767B1B476793588F885AB698C852D4A6E77A252D6380FCAF068",
			yA:    "55BC91A39C9EC01DEE36017B7D673A931236D2F1F5C83942D049E3FA20607493E0D038FF2FD30C2AB67D15C85F7FAA59",
			dB:    "032640BC6003C59260F7250C3DB58CE647F98E1260ACCE4ACDA3DD869F74E01F8BA5E0324309DB6A9831497ABAC96670",
			xB:    "4D44326F269A597A5B58BBA565DA5556ED7FD9A8A9EB76C25F46DB69D19DC8CE6AD18E404B15738B2086DF37E71D1EB4",
			yB:    "62D692136DE56CBE93BF5FA3188EF58BC8A3A0EC6C1E151A21038A42E9185329B5B275903D192F8D4E1F32FE9CC78C48",
			xZ:    "0BD9D3A7EA0B3D519D09D8E48D0785FB744A6B355E6304BC51C229FBBCE239BBADF6403715C35D4FB2A5444F575D4F42",
			yZ:    "0DF213417EBE4D8E40A5F76F66C56470C489A3478D146DECF6DF0D94BAE9E598157290F8756066975F1DB34B2324B7BD",
		},
		{
			name:  "brainpoolP512r1 (RFC 7027 appendix A)",
			curve: BrainpoolP512r1(),
			dA:    "16302FF0DBBB5A8D733DAB7141C1B45ACBC8715939677F6A56850A38BD87BD59B09E80279609FF333EB9D4C061231FB26F92EEB04982A5F1D1764CAD57665422",
			xA:    "0A420517E406AAC0ACDCE90FCD71487718D3B953EFD7FBEC5F7F27E28C6149999397E91E029E06457DB2D3E640668B392C2A7E737A7F0BF04436D11640FD09FD",
			yA:    "72E6882E8DB28AAD36237CD25D580DB23783961C8DC52DFA2EC138AD472A0FCEF3887CF62B623B2A87DE5C588301EA3E5FC269B373B60724F5E82A6AD147FDE7",
			dB:    "230E18E1BCC88A362FA54E4EA3902009292F7F8033624FD471B5D8ACE49D12CFABBC19963DAB8E2F1EBA00BFFB29E4D72D13F2224562F405CB80503666B25429",
			xB:    "9D45F66DE5D67E2E6DB6E93A59CE0BB48106097FF78A081DE781CDB31FCE8CCBAAEA8DD4320C4119F1E9CD437A2EAB3731FA9668AB268D871DEDA55A5473199F",
			yB:    "2FDC313095BCDD5FB3A91636F07A959C8E86B5636A1E930E8396049CB481961D365CC11453A06C719835475B12CB52FC3C383BCE35E27EF194512B71876285FA",
			xZ:    "A7927098655F1F9976FA50A9D566865DC530331846381C87256BAF3226244B76D36403C024D7BBF0AA0803EAFF405D3D24F11A9B5C0BEF679FE1454B21C4CD1F",
			yZ:    "7DB71C3DEF63212841C463E881BDCF055523BD368240E6C3143BD8DEF8B3B3223B95E0F53082FF5E412F4222537A43DF1C6D25729DDB51620A832BE6A26680A2",
		},
		{
			name:      "brainpoolP160r1 (OpenSSL 3.6.5)",
			curve:     BrainpoolP160r1(),
			dA:        "9007F6A601692D09C8097508B06BB1CA60068702",
			xA:        "558B0304B54E0BA6CE2D65F26EC67BF72FC92C04",
			yA:        "AD23B493E0E164DAF6295B2B5D18B8E104FFB51A",
			dB:        "54A73DC53FF5734B3CC786ADD8A1A3A1CAAB2884",
			xB:        "4D1F1495EB48810E4FCCE24C02B3FBE7B88AD376",
			yB:        "AD7E514F72E27B7EBFBBB74CB971B8122F78775A",
			xZ:        "921E4BA8DAB8CD09EF070D11F6AEBBC7286FB73D",
			msg:       "gmrtd primecurve known-answer test",
			signature: "302C02141ECDEBE42B86F8A8343202433E9B99BDFDAFCD90021443E59C638437958A8C1870347D581CFA1D3A046A",
		},
		{
			name:      "brainpoolP192r1 (OpenSSL 3.6.5)",
			curve:     BrainpoolP192r1(),
			dA:        "0A20917626683F09FA508C8084EF6E8C2B8D2FB0E2EE9DF4",
			xA:        "40A7DFB9B56C74A1B39DD4EE3A74FE0BD4FD0B9E0FEDD898",
			yA:        "4E581548108CEFCEFE9D7309157C79CD7E6DD95CB0F7C745",
			dB:        "C184C2CE31187848580EE43BE72F877C36E45CFF4E158452",
			xB:        "B8DBB523803A9C0106BF789BE260F27E06741B79FF537CE4",
			yB:        "72626097DE745CE9F46172A0F8F8FB50DDA14D87E7320909",
			xZ:        "BE2582DB07E27C2483DBECC57AD1B006869735EF9875A1E6",
			msg:       "gmrtd primecurve known-answer test",
			signature: "3035021900B1259AAB84099A399DDBE1E54032AFE91369D1067D30C2AB02183364C89B88040C29A019F57A390073147D85274ABB0C7FD2",
		},
		{
			name:      "brainpoolP224r1 (OpenSSL 3.6.5)",
			curve:     BrainpoolP224r1(),
			dA:        "1DF3C7D00836AC8808C4A362CD032132F184724426BEA4A30BC92329",
			xA:        "C2C79492CF7051186A56D99B1B94629719B9AFF0F5361ABC49FA0B00",
			yA:        "0B093A98E8AA548D212FF66C0D2ED592DAA681F0205E742E5CF56491",
			dB:        "4A02D1E615D08B2EBBAB39145DD7E480BE5AEDF1773FF9BF0ED71C63",
			xB:        "6587F71115D2F7872F5792747B9AF61B4FE1B1F177E28964A588B466",
			yB:        "C36755A1F03A124EF75C515CAA313A9A7C406A0900A7110212BEFC63",
			xZ:        "44326B78EACBF32199A870C17D2FF727AD0616DC82521E0F89721752",
			msg:       "gmrtd primecurve known-answer test",
			signature: "303C021C6118BC7793256D4F8C1FC41ED45412673C49763D3EA8D35AC4670D45021C55E873DB457FD5CB80E35E40C8E05D1CD669D3DD95CD5A8FD840E268",
		},
		{
			name:      "brainpoolP320r1 (OpenSSL 3.6.5)",
			curve:     BrainpoolP320r1(),
			dA:        "7CE8F6B39CB0A7F2DE83F88B48BC9F9213185ABA2E4341AB05D30AFE03543BAED6253C2A8892BFB4",
			xA:        "0D414D16B83E8BA8B67DA481473C0F3DC1D9AFEBDF221F063BAACEE8FC521F140034B466D77C27C4",
			yA:        "928816294F9CEC5EEA92F41256E44FA7D5CFB5855ECF09E602231FE7B65412539CAAA7325449DB39",
			dB:        "85459D11851727AA7E0908E93F7EFD3579313BBC0FAE7A6C766BD696404A0019F8C523DC6F6B6BC8",
			xB:        "90D48510E6FB99CC14930681EF76C1576E2D0C25ECF24785CC44973481C9DCF33A39D50D7A7DC993",
			yB:        "74FC8BAC7939DF987A13CC171142946F87C750A88D29FF9C0DA07C83CBB08A9F3381111B1E3F876E",
			xZ:        "0CBFE5C3C723C6BFF2D77D59812AFDC3530A0CAEC12F0ABF87E3793B3EC369D210B9BED2193C126C",
			msg:       "gmrtd primecurve known-answer test",
			signature: "3055022813663B2B361583DE98B2ED7792693BD951D8DC76127F2CB69FF48CFE08F80DDBB369CC573327464E0229008CC09F45B48929DC8F08B6A49C765F369285AFB76B097B4B43FF6F335F9B6F5F81B5BCBB4F800AB3",
		},
	}

	for _, tc := range testCases {
		tc.check(t)
	}
}

func readWycheproof(t *testing.T, file string, out any) {
	t.Helper()

	f, err := os.Open(filepath.Join("testdata", "wycheproof", file))
	if err != nil {
		t.Fatalf("%s: %s", file, err)
	}
	defer f.Close()

	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("%s: %s", file, err)
	}
	if err := json.NewDecoder(zr).Decode(out); err != nil {
		t.Fatalf("%s: %s", file, err)
	}
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()

	out, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex in test vector: %s", err)
	}
	return out
}

type wycheproofECDH struct {
	TestGroups []struct {
		Tests []wycheproofECDHVector `json:"tests"`
	} `json:"testGroups"`
}

type wycheproofECDHVector struct {
	TcId    int    `json:"tcId"`
	Comment string `json:"comment"`
	Public  string `json:"public"`
	Private string `json:"private"`
	Shared  string `json:"shared"`
	Result  string `json:"result"`
}

// wycheproofPoint returns the encoded point of a DER-encoded public key that names curveOid.
// The ECDH vectors also carry keys with other curves, explicit parameters and malformed
// ASN.1, which test a key parser rather than the curve, so those report false.
func wycheproofPoint(der []byte, curveOid asn1.ObjectIdentifier) ([]byte, bool) {
	var key struct {
		Algorithm struct {
			Algorithm asn1.ObjectIdentifier
			Curve     asn1.ObjectIdentifier
		}
		PublicKey asn1.BitString
	}

	rest, err := asn1.Unmarshal(der, &key)
	if err != nil || len(rest) != 0 {
		return nil, false
	}
	if encoded, err := asn1.Marshal(key); err != nil || !bytes.Equal(encoded, der) {
		return nil, false
	}
	if !key.Algorithm.Algorithm.Equal(oid.OidEcPublicKey) || !key.Algorithm.Curve.Equal(curveOid) {
		return nil, false
	}

	return key.PublicKey.Bytes, true
}

// The arithmetic is the same code for every curve, and the known answers above check each
// curve's parameters, so the Wycheproof vectors, which probe the arithmetic's edge cases, are
// only run for brainpoolP256r1: they take most of this package's test time, several times
// over under the race detector.
//
// The counts pin how many vectors reach the curve, so that a change to wycheproofPoint or to
// the vendored files cannot quietly leave the arithmetic untested.
func TestBrainpoolWycheproofECDH(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		file        string
		curve       elliptic.Curve
		curveOid    asn1.ObjectIdentifier
		expAccepted int
		expRejected int
		expSkipped  int
	}{
		{"ecdh_brainpoolP256r1_test.json.gz", BrainpoolP256r1(), oid.OidBrainpoolP256r1, 517, 31, 256},
	}

	for _, tc := range testCases {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()

			var vectors wycheproofECDH
			readWycheproof(t, tc.file, &vectors)

			var accepted, rejected, skipped int
			for _, group := range vectors.TestGroups {
				for _, vector := range group.Tests {
					switch checkWycheproofECDH(t, tc.curve, tc.curveOid, vector) {
					case "accepted":
						accepted++
					case "rejected":
						rejected++
					default:
						skipped++
					}
				}
			}

			if accepted != tc.expAccepted || rejected != tc.expRejected || skipped != tc.expSkipped {
				t.Errorf("accepted %d, rejected %d, skipped %d, want %d, %d, %d",
					accepted, rejected, skipped, tc.expAccepted, tc.expRejected, tc.expSkipped)
			}
		})
	}
}

func checkWycheproofECDH(t *testing.T, curve elliptic.Curve, curveOid asn1.ObjectIdentifier, vector wycheproofECDHVector) string {
	t.Helper()

	point, ok := wycheproofPoint(mustDecodeHex(t, vector.Public), curveOid)
	if !ok {
		return "skipped"
	}

	x, y := elliptic.Unmarshal(curve, point)
	if x == nil {
		if vector.Result == "valid" {
			t.Errorf("#%d (%s): valid public key rejected", vector.TcId, vector.Comment)
		}
		return "rejected"
	}
	if vector.Result == "invalid" {
		t.Errorf("#%d (%s): invalid public key accepted", vector.TcId, vector.Comment)
		return "accepted"
	}

	sharedX, _ := curve.ScalarMult(x, y, mustDecodeHex(t, vector.Private))
	size := (curve.Params().BitSize + 7) / 8
	if got := hex.EncodeToString(sharedX.FillBytes(make([]byte, size))); got != vector.Shared {
		t.Errorf("#%d (%s): shared secret %s, want %s", vector.TcId, vector.Comment, got, vector.Shared)
	}

	return "accepted"
}

type wycheproofECDSA struct {
	TestGroups []struct {
		PublicKey struct {
			Uncompressed string `json:"uncompressed"`
		} `json:"publicKey"`
		Sha   string `json:"sha"`
		Tests []struct {
			TcId    int    `json:"tcId"`
			Comment string `json:"comment"`
			Msg     string `json:"msg"`
			Sig     string `json:"sig"`
			Result  string `json:"result"`
		} `json:"tests"`
	} `json:"testGroups"`
}

func wycheproofDigest(t *testing.T, sha string, msg []byte) []byte {
	t.Helper()

	if sha != "SHA-256" {
		t.Fatalf("unsupported hash %q", sha)
	}
	digest := sha256.Sum256(msg)
	return digest[:]
}

// The signatures are verified by crypto/ecdsa, as in cms and activeauth, which exercises the
// curve's multiplication of the base point and of a public key, and its addition.
func TestBrainpoolWycheproofECDSA(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		file     string
		curve    elliptic.Curve
		expTests int
	}{
		{"ecdsa_brainpoolP256r1_sha256_test.json.gz", BrainpoolP256r1(), 485},
	}

	for _, tc := range testCases {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()

			var vectors wycheproofECDSA
			readWycheproof(t, tc.file, &vectors)

			tests := 0
			for _, group := range vectors.TestGroups {
				x, y := elliptic.Unmarshal(tc.curve, mustDecodeHex(t, group.PublicKey.Uncompressed))
				if x == nil {
					t.Fatalf("public key %s rejected", group.PublicKey.Uncompressed)
				}
				pub := &ecdsa.PublicKey{Curve: tc.curve, X: x, Y: y}

				for _, vector := range group.Tests {
					tests++
					digest := wycheproofDigest(t, group.Sha, mustDecodeHex(t, vector.Msg))
					got := ecdsa.VerifyASN1(pub, digest, mustDecodeHex(t, vector.Sig))
					if want := vector.Result == "valid"; got != want {
						t.Errorf("#%d (%s): verified = %t, want %t", vector.TcId, vector.Comment, got, want)
					}
				}
			}

			if tests != tc.expTests {
				t.Errorf("ran %d tests, want %d", tests, tc.expTests)
			}
		})
	}
}
