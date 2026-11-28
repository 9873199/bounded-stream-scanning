package sources

// Fragment represents a fragment of a source with its meta data
type Fragment struct {
	// Raw is the raw content of the fragment
	Raw string

	Bytes []byte

	// FilePath is the path to the file if applicable.
	// The path separator MUST be normalized to `/`.
	FilePath    string
	SymlinkFile string
	// WindowsFilePath is the path with the original separator.
	// This provides a backwards-compatible solution to https://github.com/gitleaks/gitleaks/issues/1565.
	WindowsFilePath string `json:"-"` // TODO: remove this in v9.

	// CommitSHA is the SHA of the commit if applicable
	CommitSHA string // TODO: remove this in v9 and use CommitInfo instead

	// StartLine is the line number this fragment starts on
	StartLine int

	// CommitInfo captures additional information about the git commit if applicable
	CommitInfo *CommitInfo

	InheritedFromFinding bool // Indicates if this fragment is inherited from a finding

	// ScanStart limits regexp matching to Raw[ScanStart:]. It is used by the
	// bounded stream scanner to rescan a buffer without re-emitting matches
	// that have already been consumed.
	ScanStart int `json:"-"`

	// TrackSpans asks the detector to populate report.Finding.StartByte and
	// EndByte with the half-open byte interval in Raw.
	TrackSpans bool `json:"-"`

	// NoDecode disables encoded-value expansion for this fragment. The stream
	// scanner uses this for the continuous, strictly bounded raw-byte mode.
	NoDecode bool `json:"-"`
}
