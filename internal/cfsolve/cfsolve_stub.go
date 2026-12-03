// Stub for when the cfsolve static library is not available.
// This allows the project to build without CGO/cfsolve by default.
// Build with -tags cfsolve to enable the real implementation.

//go:build !cfsolve-pruned

package cfsolve

import "fmt"

// AnalysisResult holds the output of cfsolve_analyze.
type AnalysisResult struct {
        Deobfuscated   bool
        VMFound        bool
        InitialProgram string
        RunnerName     string
        EncoderName    string
        Alphabet       string
        Modulus        string
        Secret         string
        PostURL        string
        CfChl          string
        Options        []byte
        Window         []byte
        Built          []byte
        PayloadFields  []byte
        Error          string
}

// Analyze is a stub that returns an error when the cfsolve static library
// is not available. Build with -tags cfsolve to enable the real CGO
// implementation.
func Analyze(orchestratorJS string, pageURL string, initialProgram string) (*AnalysisResult, error) {
        return nil, fmt.Errorf("cfsolve static library not available (build with -tags cfsolve)")
}

// Encode is a stub that returns an error when the cfsolve static library
// is not available.
func Encode(orchestratorJS string, pageURL string) (string, error) {
        return "", fmt.Errorf("cfsolve static library not available (build with -tags cfsolve)")
}

// EncodeWithParams is a stub that returns an error when the cfsolve static
// library is not available.
func EncodeWithParams(alphabet, modulusHex, secretHex, orchestratorJS, pageURL string) (string, error) {
        return "", fmt.Errorf("cfsolve static library not available (build with -tags cfsolve)")
}

func (r *AnalysisResult) HasInstalledOptions() bool { return false }
func (r *AnalysisResult) HasWindowGlobals() bool    { return false }
func (r *AnalysisResult) HasBuiltGlobals() bool     { return false }
func (r *AnalysisResult) HasPayloadFields() bool    { return false }
