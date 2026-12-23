package cms

import (
	"crypto/elliptic"

	"github.com/gmrtd/gmrtd/cryptoutils"
)

// GetCurveName returns a human-readable name for the curve
//
// Deprecated: use the Name method of a cryptoutils.Curve. The methods of an elliptic.Curve
// are deprecated.
func GetCurveName(curve elliptic.Curve) string {
	if known := cryptoutils.CurveFromElliptic(curve); known != nil {
		return known.Name()
	}
	if name := curve.Params().Name; name != "" {
		return name
	}
	return "Unknown"
}

// getAlternativeCurves returns the other curves whose keys have the size of curve's keys:
// for most sizes that is the NIST or Brainpool counterpart.
func getAlternativeCurves(curve *cryptoutils.Curve) []*cryptoutils.Curve {
	var alternatives []*cryptoutils.Curve

	for _, alt := range cryptoutils.Curves() {
		if alt != curve && alt.OrderBits() == curve.OrderBits() {
			alternatives = append(alternatives, alt)
		}
	}

	return alternatives
}
