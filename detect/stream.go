package detect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/logging"
	"github.com/zricethezav/gitleaks/v8/report"
)

type syntaxRegexp = syntax.Regexp

const (
	syntaxOpNoMatch        = syntax.OpNoMatch
	syntaxOpEmptyMatch     = syntax.OpEmptyMatch
	syntaxOpLiteral        = syntax.OpLiteral
	syntaxOpCharClass      = syntax.OpCharClass
	syntaxOpAnyCharNotNL   = syntax.OpAnyCharNotNL
	syntaxOpAnyChar        = syntax.OpAnyChar
	syntaxOpBeginLine      = syntax.OpBeginLine
	syntaxOpEndLine        = syntax.OpEndLine
	syntaxOpBeginText      = syntax.OpBeginText
	syntaxOpEndText        = syntax.OpEndText
	syntaxOpWordBoundary   = syntax.OpWordBoundary
	syntaxOpNoWordBoundary = syntax.OpNoWordBoundary
	syntaxOpCapture        = syntax.OpCapture
	syntaxOpConcat         = syntax.OpConcat
	syntaxOpAlternate      = syntax.OpAlternate
	syntaxOpQuest          = syntax.OpQuest
	syntaxOpStar           = syntax.OpStar
	syntaxOpPlus           = syntax.OpPlus
	syntaxOpRepeat         = syntax.OpRepeat
)

func syntaxParse(pattern string) (*syntaxRegexp, error) {
	return syntax.Parse(pattern, syntax.Perl)
}

const (
	// DefaultStreamBufferSize is the amount of new data read from a reader at
	// a time in continuous mode.
	DefaultStreamBufferSize = 64 * 1024

	// DefaultStreamMaxMatchLength is the default upper bound for a single
	// regexp match. Rules whose match can be longer are rejected in strict
	// continuous mode.
	DefaultStreamMaxMatchLength int64 = 1 << 20

	// DefaultStreamContextBytes leaves room for a complete UTF-8 rune on each
	// side of a stable match.
	DefaultStreamContextBytes = 4

	// DefaultStreamMaxLineBytes bounds the line retained for exact line
	// reporting and line-targeted allowlists.
	DefaultStreamMaxLineBytes int64 = 1 << 20

	// DefaultStreamMaxWholeFileBytes bounds the explicit whole-file fallback
	// used for decoding and other rules that cannot be proven streamable.
	DefaultStreamMaxWholeFileBytes int64 = 64 << 20
)

var (
	// ErrStreamUnsupported identifies a configuration that strict continuous
	// mode cannot evaluate with bounded memory and exact-equivalence guarantees.
	ErrStreamUnsupported = errors.New("strict stream mode rejected configuration")

	// ErrStreamLimit identifies a configured boundary that was exceeded.
	ErrStreamLimit = errors.New("strict stream limit exceeded")
)

// StreamMode selects how a stream scan handles operations, such as decoding,
// that cannot generally be proven equivalent with a bounded window.
type StreamMode int

const (
	// StreamModeContinuous scans raw bytes only. It requires every regexp rule
	// to have a finite, bounded match length and rejects any rule or detector
	// setting that cannot be proven equivalent. The detector must have
	// MaxDecodeDepth == 0 so encoded-only secrets are not silently omitted.
	StreamModeContinuous StreamMode = iota

	// StreamModeWholeFile is the explicit limited whole-file fallback. It uses
	// the normal one-shot detector, including decoding and required rules, but
	// refuses files larger than MaxWholeFileBytes instead of silently
	// truncating or skipping them.
	StreamModeWholeFile
)

// StreamOptions configures DetectStream.
type StreamOptions struct {
	Mode StreamMode

	// BufferSize is the maximum number of new bytes requested from a reader at
	// one time. Zero uses DefaultStreamBufferSize.
	BufferSize int

	// MaxMatchLength is the maximum bytes any eligible regexp may match. Zero
	// uses DefaultStreamMaxMatchLength. A rule above this bound is rejected in
	// continuous mode.
	MaxMatchLength int64

	// ContextBytes is extra right-side context retained before a match is
	// considered stable. Zero uses DefaultStreamContextBytes.
	ContextBytes int

	// MaxLineBytes bounds the current line retained for the report and
	// line-targeted allowlists. Zero uses DefaultStreamMaxLineBytes.
	MaxLineBytes int64

	// MaxWholeFileBytes bounds StreamModeWholeFile. Zero uses
	// DefaultStreamMaxWholeFileBytes.
	MaxWholeFileBytes int64

	// Redact is the percentage of each secret to remove. The stream contract
	// redacts 100% by default.
	Redact uint

	// DisableRedaction is the explicit opt-out from the default redaction.
	DisableRedaction bool
}

// StreamFile is one named reader in a continuous stream.
type StreamFile struct {
	Path        string
	SymlinkFile string
	Reader      io.Reader
}

// StreamStatus distinguishes a completed scan from a partial or rejected one.
type StreamStatus string

const (
	StreamStatusComplete StreamStatus = "complete"
	StreamStatusPartial  StreamStatus = "partial"
	StreamStatusRejected StreamStatus = "rejected"
)

// StreamStats provides evidence for the bounded-memory and byte-processing
// claims. Peak values exclude the returned findings.
type StreamStats struct {
	Files              int
	BytesRead          int64
	RegexBytes         int64
	PeakBufferBytes    int
	PeakBufferCapacity int
}

// StreamResult is returned for both complete and partial scans. On error,
// callers should still inspect Findings and Status: partial results are
// explicitly not equivalent to a completed whole-file scan.
type StreamResult struct {
	Status   StreamStatus
	Findings []report.Finding
	Stats    StreamStats
}

// StreamRuleStatus describes whether a rule is eligible for strict,
// bounded-memory continuous scanning.
type StreamRuleStatus struct {
	RuleID         string
	Eligible       bool
	MaxMatchLength int64
	Reason         string
}

// StreamRejectionError lists all rules and settings that prevented a strict
// continuous scan. It intentionally fails before reading input.
type StreamRejectionError struct {
	Reason string
	Rules  []StreamRuleStatus
}

func (e *StreamRejectionError) Error() string {
	var parts []string
	if e.Reason != "" {
		parts = append(parts, e.Reason)
	}
	for _, rule := range e.Rules {
		if rule.Eligible {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s: %s", rule.RuleID, rule.Reason))
	}
	if len(parts) == 0 {
		return ErrStreamUnsupported.Error()
	}
	return ErrStreamUnsupported.Error() + ": " + strings.Join(parts, "; ")
}

func (e *StreamRejectionError) Unwrap() error {
	return ErrStreamUnsupported
}

// StreamLimitError reports which configured boundary was exceeded. The scan is
// partial; it is not reported as a successful, equivalent scan.
type StreamLimitError struct {
	File     string
	Name     string
	Limit    int64
	Observed int64
}

func (e *StreamLimitError) Error() string {
	return fmt.Sprintf(
		"%s: %s: %s exceeded: limit=%d observed=%d",
		ErrStreamLimit,
		e.File,
		e.Name,
		e.Limit,
		e.Observed,
	)
}

func (e *StreamLimitError) Unwrap() error {
	return ErrStreamLimit
}

// DetectStream scans one or more named readers. Files are independent: carry
// state, line state, rule frontiers, and deduplication are all reset at every
// file boundary. No input is read when strict validation rejects the config.
//
// In continuous mode the returned findings are equivalent to a one-shot scan
// of the same bytes with decoding disabled for every eligible regexp rule.
// In whole-file mode they are equivalent to the normal one-shot detector for
// files within MaxWholeFileBytes.
func (d *Detector) DetectStream(ctx context.Context, files []StreamFile, opts StreamOptions) (*StreamResult, error) {
	opts = effectiveStreamOptions(opts)
	result := &StreamResult{
		Status:   StreamStatusComplete,
		Findings: make([]report.Finding, 0),
	}

	if err := d.validateStreamOptions(opts); err != nil {
		result.Status = StreamStatusRejected
		return result, err
	}

	redact := streamRedaction(opts)
	for i, file := range files {
		if file.Reader == nil {
			if i == 0 {
				result.Status = StreamStatusRejected
			} else {
				result.Status = StreamStatusPartial
			}
			return result, &StreamRejectionError{Reason: fmt.Sprintf("file %d has a nil reader", i)}
		}

		var (
			findings []report.Finding
			err      error
		)
		switch opts.Mode {
		case StreamModeContinuous:
			findings, err = d.scanStreamContinuous(ctx, file, opts, result)
		case StreamModeWholeFile:
			findings, err = d.scanStreamWholeFile(ctx, file, opts, result)
		}
		result.Stats.Files++
		if len(findings) > 0 {
			result.Findings = append(result.Findings, finalizeStreamFindings(findings, redact)...)
		}
		if err != nil {
			result.Status = StreamStatusPartial
			sortStreamFindings(result.Findings)
			return result, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			result.Status = StreamStatusPartial
			sortStreamFindings(result.Findings)
			return result, ctxErr
		}
	}

	sortStreamFindings(result.Findings)
	return result, nil
}

// DetectReaderStream is the single-reader convenience form of DetectStream.
func (d *Detector) DetectReaderStream(ctx context.Context, path string, r io.Reader, opts StreamOptions) (*StreamResult, error) {
	return d.DetectStream(ctx, []StreamFile{{Path: path, Reader: r}}, opts)
}

// StreamRuleStatuses returns the strict continuous-mode eligibility of every
// configured rule. It does not read or validate findings.
func (d *Detector) StreamRuleStatuses(opts StreamOptions) []StreamRuleStatus {
	opts = effectiveStreamOptions(opts)
	return d.streamRuleStatuses(opts)
}

func effectiveStreamOptions(opts StreamOptions) StreamOptions {
	if opts.BufferSize <= 0 {
		opts.BufferSize = DefaultStreamBufferSize
	}
	if opts.MaxMatchLength <= 0 {
		opts.MaxMatchLength = DefaultStreamMaxMatchLength
	}
	if opts.ContextBytes <= 0 {
		opts.ContextBytes = DefaultStreamContextBytes
	}
	if opts.MaxLineBytes <= 0 {
		opts.MaxLineBytes = DefaultStreamMaxLineBytes
	}
	if opts.MaxWholeFileBytes <= 0 {
		opts.MaxWholeFileBytes = DefaultStreamMaxWholeFileBytes
	}
	return opts
}

func streamRedaction(opts StreamOptions) uint {
	if opts.DisableRedaction {
		return 0
	}
	if opts.Redact == 0 {
		return 100
	}
	return opts.Redact
}

func (d *Detector) validateStreamOptions(opts StreamOptions) error {
	if opts.Mode != StreamModeContinuous && opts.Mode != StreamModeWholeFile {
		return &StreamRejectionError{Reason: "unknown stream mode"}
	}
	if opts.BufferSize <= 0 || opts.MaxMatchLength <= 0 || opts.ContextBytes <= 0 ||
		opts.MaxLineBytes <= 0 || opts.MaxWholeFileBytes <= 0 {
		return &StreamRejectionError{Reason: "all stream limits must be positive"}
	}
	if opts.Mode != StreamModeContinuous {
		return nil
	}

	var reasons []string
	if d.MaxDecodeDepth > 0 {
		reasons = append(reasons,
			"detector MaxDecodeDepth > 0; use StreamModeWholeFile for decoded scans or set MaxDecodeDepth to 0")
	}
	if d.MaxTargetMegaBytes > 0 {
		reasons = append(reasons,
			"detector MaxTargetMegaBytes > 0 requires a whole-file size decision; use StreamModeWholeFile")
	}
	statuses := d.streamRuleStatuses(opts)
	ineligible := false
	for _, status := range statuses {
		if !status.Eligible {
			ineligible = true
		}
	}
	if len(reasons) > 0 || ineligible {
		return &StreamRejectionError{Reason: strings.Join(reasons, "; "), Rules: statuses}
	}
	return nil
}

func (d *Detector) streamRuleStatuses(opts StreamOptions) []StreamRuleStatus {
	rules := d.streamOrderedRules()

	statuses := make([]StreamRuleStatus, 0, len(rules))
	for _, rule := range rules {
		status := StreamRuleStatus{RuleID: rule.RuleID, Eligible: true}
		if len(rule.RequiredRules) > 0 {
			status.Eligible = false
			status.Reason = "composite rules with required rules need cross-window state; use StreamModeWholeFile"
			statuses = append(statuses, status)
			continue
		}
		if rule.Regex == nil {
			statuses = append(statuses, status)
			continue
		}

		bounds, err := analyzeRegexpBounds(rule.Regex.String())
		if err != nil {
			status.Eligible = false
			status.Reason = "cannot parse regexp: " + err.Error()
			statuses = append(statuses, status)
			continue
		}
		status.MaxMatchLength = bounds.max
		if bounds.reason != "" {
			status.Eligible = false
			status.Reason = bounds.reason
		} else if bounds.max > opts.MaxMatchLength {
			status.Eligible = false
			status.Reason = fmt.Sprintf(
				"maximum match length %d exceeds configured limit %d",
				bounds.max,
				opts.MaxMatchLength,
			)
		} else if bounds.min == 0 {
			status.Eligible = false
			status.Reason = "regexp can match an empty string, which has no stable byte interval"
		}
		statuses = append(statuses, status)
	}
	return statuses
}

func (d *Detector) streamOrderedRules() []config.Rule {
	rules := d.Config.GetOrderedRules()
	if len(rules) == len(d.Config.Rules) {
		return rules
	}

	seen := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		seen[rule.RuleID] = struct{}{}
	}
	missing := make([]string, 0, len(d.Config.Rules)-len(rules))
	for id := range d.Config.Rules {
		if _, ok := seen[id]; !ok {
			missing = append(missing, id)
		}
	}
	sort.Strings(missing)
	for _, id := range missing {
		rules = append(rules, d.Config.Rules[id])
	}
	return rules
}

type regexpBounds struct {
	min    int64
	max    int64
	reason string
}

func analyzeRegexpBounds(pattern string) (regexpBounds, error) {
	parsed, err := syntaxParse(pattern)
	if err != nil {
		return regexpBounds{}, err
	}
	return regexpBoundsOf(parsed), nil
}

func regexpBoundsOf(re *syntaxRegexp) regexpBounds {
	switch re.Op {
	case syntaxOpNoMatch:
		// A rule that can never match is harmless. Report a non-zero width so
		// it is not mistaken for a nullable expression.
		return regexpBounds{min: 1, max: 1}
	case syntaxOpEmptyMatch:
		return regexpBounds{}
	case syntaxOpLiteral:
		var width int64
		for _, r := range re.Rune {
			n := utf8.RuneLen(r)
			if n < 1 {
				n = 1
			}
			if re.Flags&syntax.FoldCase != 0 && n < 4 {
				// Simple Unicode case folding can map an ASCII rune to a
				// multi-byte rune (for example, K and the Kelvin sign).
				n = 4
			}
			width += int64(n)
		}
		return regexpBounds{min: width, max: width}
	case syntaxOpCharClass:
		if re.Flags&syntax.FoldCase != 0 {
			return regexpBounds{min: 1, max: 4}
		}
		max := int64(1)
		for i := 0; i+1 < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			switch {
			case lo <= 0x10FFFF && hi >= 0x10000:
				max = 4
			case lo <= 0xFFFF && hi >= 0x800 && max < 3:
				max = 3
			case lo <= 0x7FF && hi >= 0x80 && max < 2:
				max = 2
			}
		}
		return regexpBounds{min: 1, max: max}
	case syntaxOpAnyCharNotNL, syntaxOpAnyChar:
		return regexpBounds{min: 1, max: 4}
	case syntaxOpBeginLine, syntaxOpEndLine, syntaxOpBeginText, syntaxOpEndText,
		syntaxOpWordBoundary, syntaxOpNoWordBoundary:
		return regexpBounds{reason: "line/text anchors and word boundaries require unbounded or untracked context"}
	case syntaxOpCapture:
		return regexpBoundsOf(re.Sub[0])
	case syntaxOpConcat:
		var bounds regexpBounds
		for _, sub := range re.Sub {
			child := regexpBoundsOf(sub)
			if child.reason != "" {
				return child
			}
			bounds.min = saturatingAdd(bounds.min, child.min)
			bounds.max = saturatingAdd(bounds.max, child.max)
		}
		return bounds
	case syntaxOpAlternate:
		if len(re.Sub) == 0 {
			return regexpBounds{}
		}
		bounds := regexpBoundsOf(re.Sub[0])
		if bounds.reason != "" {
			return bounds
		}
		for _, sub := range re.Sub[1:] {
			child := regexpBoundsOf(sub)
			if child.reason != "" {
				return child
			}
			if child.min < bounds.min {
				bounds.min = child.min
			}
			if child.max > bounds.max {
				bounds.max = child.max
			}
		}
		return bounds
	case syntaxOpQuest:
		child := regexpBoundsOf(re.Sub[0])
		if child.reason != "" {
			return child
		}
		child.min = 0
		return child
	case syntaxOpStar:
		child := regexpBoundsOf(re.Sub[0])
		if child.reason != "" {
			return child
		}
		if child.max == 0 {
			return regexpBounds{}
		}
		return regexpBounds{reason: "unbounded repetition prevents a finite carry bound"}
	case syntaxOpPlus:
		child := regexpBoundsOf(re.Sub[0])
		if child.reason != "" {
			return child
		}
		if child.max == 0 {
			return regexpBounds{}
		}
		return regexpBounds{reason: "unbounded repetition prevents a finite carry bound"}
	case syntaxOpRepeat:
		child := regexpBoundsOf(re.Sub[0])
		if child.reason != "" || child.max < 0 {
			return child
		}
		if re.Max < 0 {
			return regexpBounds{reason: "unbounded repetition prevents a finite carry bound"}
		}
		max := saturatingMul(int64(re.Max), child.max)
		min := saturatingMul(int64(re.Min), child.min)
		return regexpBounds{min: min, max: max}
	default:
		return regexpBounds{reason: "unsupported regexp construct cannot be bounded"}
	}
}

func saturatingAdd(a, b int64) int64 {
	if a > (1<<62)-b {
		return 1 << 62
	}
	return a + b
}

func saturatingMul(a, b int64) int64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > (1<<62)/b {
		return 1 << 62
	}
	return a * b
}

func (d *Detector) scanStreamContinuous(
	ctx context.Context,
	file StreamFile,
	opts StreamOptions,
	result *StreamResult,
) ([]report.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fragment := Fragment{
		FilePath:    file.Path,
		SymlinkFile: file.SymlinkFile,
		StartLine:   1,
		TrackSpans:  true,
		NoDecode:    true,
	}

	if d.streamPathSkipped(fragment) {
		return nil, nil
	}

	scanner := &continuousScanner{
		detector:   d,
		opts:       opts,
		file:       file,
		fragment:   fragment,
		ruleStates: make(map[string]int64),
		seen:       make(map[string]struct{}),
		stats:      &result.Stats,
	}
	scanner.initRules()
	scanner.emitPathOnlyRules()

	readBuf := make([]byte, opts.BufferSize)
	emptyReads := 0
	for {
		if err := ctx.Err(); err != nil {
			return scanner.findings, err
		}

		n, readErr := file.Reader.Read(readBuf)
		if n > 0 {
			scanner.buf = append(scanner.buf, readBuf[:n]...)
			scanner.totalRead += int64(n)
			scanner.stats.BytesRead += int64(n)
			d.TotalBytes.Add(uint64(n))
			scanner.notePeak()
		}

		switch {
		case errors.Is(readErr, io.EOF):
			if err := scanner.scan(ctx, true); err != nil {
				return scanner.findings, err
			}
			return scanner.findings, nil
		case readErr != nil:
			// Preserve only findings from fully bounded, completed windows.
			// The scan as a whole is still partial.
			_ = scanner.scan(ctx, false)
			return scanner.findings, fmt.Errorf("stream read %s: %w", displayStreamPath(file.Path), readErr)
		case n == 0:
			emptyReads++
			if emptyReads >= 100 {
				return scanner.findings, fmt.Errorf("stream read %s: %w", displayStreamPath(file.Path), io.ErrNoProgress)
			}
			continue
		default:
			emptyReads = 0
			if err := scanner.scan(ctx, false); err != nil {
				return scanner.findings, err
			}
		}
	}
}

func (d *Detector) scanStreamWholeFile(
	ctx context.Context,
	file StreamFile,
	opts StreamOptions,
	result *StreamResult,
) ([]report.Finding, error) {
	readBuf := make([]byte, opts.BufferSize)
	data := make([]byte, 0, minInt(opts.BufferSize, int(opts.MaxWholeFileBytes)))
	emptyReads := 0

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remaining := opts.MaxWholeFileBytes - int64(len(data))
		readSize := int64(len(readBuf))
		if remaining < readSize {
			readSize = remaining + 1
		}
		if readSize <= 0 {
			return nil, &StreamLimitError{
				File:     file.Path,
				Name:     "MaxWholeFileBytes",
				Limit:    opts.MaxWholeFileBytes,
				Observed: int64(len(data)) + 1,
			}
		}

		n, readErr := file.Reader.Read(readBuf[:readSize])
		if n > 0 {
			data = append(data, readBuf[:n]...)
			result.Stats.BytesRead += int64(n)
			if len(data) > result.Stats.PeakBufferBytes {
				result.Stats.PeakBufferBytes = len(data)
			}
			if cap(data) > result.Stats.PeakBufferCapacity {
				result.Stats.PeakBufferCapacity = cap(data)
			}
			d.TotalBytes.Add(uint64(n))
			if int64(len(data)) > opts.MaxWholeFileBytes {
				return nil, &StreamLimitError{
					File:     file.Path,
					Name:     "MaxWholeFileBytes",
					Limit:    opts.MaxWholeFileBytes,
					Observed: int64(len(data)),
				}
			}
		}

		switch {
		case errors.Is(readErr, io.EOF):
			fragment := Fragment{
				Raw:         string(data),
				Bytes:       data,
				FilePath:    file.Path,
				SymlinkFile: file.SymlinkFile,
				StartLine:   1,
				TrackSpans:  true,
			}
			result.Stats.RegexBytes += int64(len(data))
			findings := d.detectContext(ctx, fragment)
			if err := ctx.Err(); err != nil {
				return findings, err
			}
			return findings, nil
		case readErr != nil:
			return nil, fmt.Errorf("stream read %s: %w", displayStreamPath(file.Path), readErr)
		case n == 0:
			emptyReads++
			if emptyReads >= 100 {
				return nil, fmt.Errorf("stream read %s: %w", displayStreamPath(file.Path), io.ErrNoProgress)
			}
			continue
		default:
			emptyReads = 0
		}
	}
}

type continuousScanner struct {
	detector   *Detector
	opts       StreamOptions
	file       StreamFile
	fragment   Fragment
	buf        []byte
	base       int64
	baseLines  int64
	totalRead  int64
	ruleStates map[string]int64
	rules      []config.Rule
	findings   []report.Finding
	seen       map[string]struct{}
	stats      *StreamStats
}

func (s *continuousScanner) initRules() {
	for _, rule := range s.detector.streamOrderedRules() {
		if rule.Regex == nil || rule.SkipReport {
			continue
		}
		bounds, err := analyzeRegexpBounds(rule.Regex.String())
		if err != nil || bounds.reason != "" || bounds.max <= 0 {
			// validateStreamOptions has already rejected this configuration.
			continue
		}
		s.rules = append(s.rules, rule)
		s.ruleStates[rule.RuleID] = 0
	}
}

func (s *continuousScanner) emitPathOnlyRules() {
	for _, rule := range s.detector.streamOrderedRules() {
		if rule.Regex != nil || rule.SkipReport {
			continue
		}
		for _, finding := range s.detector.detectRule(s.fragment, "", rule, nil) {
			s.appendFinding(finding)
		}
	}
}

func (s *continuousScanner) scan(ctx context.Context, eof bool) error {
	if len(s.rules) == 0 {
		if eof {
			return nil
		}
		// Path-only scans do not need to retain content.
		s.discardAll()
		return nil
	}
	if err := s.enforceLineLimit(); err != nil {
		return err
	}

	newlines := findAllNewlines(s.buf)
	lower := strings.ToLower(string(s.buf))

	for i := range s.rules {
		if err := ctx.Err(); err != nil {
			return err
		}
		rule := s.rules[i]
		state := s.ruleStates[rule.RuleID]
		if state < s.base {
			state = s.base
		}

		bounds, err := analyzeRegexpBounds(rule.Regex.String())
		if err != nil || bounds.reason != "" || bounds.max <= 0 {
			continue
		}
		window := bounds.max + int64(s.opts.ContextBytes)

		if !hasRuleKeyword(lower, rule.Keywords) {
			next := s.nextStableStart(window, eof)
			if next > state {
				s.ruleStates[rule.RuleID] = next
			}
			continue
		}

		scanLocal := int(state - s.base)
		if scanLocal < 0 {
			scanLocal = 0
		}
		if scanLocal > len(s.buf) {
			scanLocal = len(s.buf)
		}
		windowRaw := string(s.buf)
		fragment := s.fragment
		fragment.Raw = windowRaw
		fragment.ScanStart = scanLocal

		found := s.detector.detectRule(fragment, windowRaw, rule, nil)
		s.stats.RegexBytes += int64(len(windowRaw) - scanLocal)
		if err := ctx.Err(); err != nil {
			return err
		}

		deferred := int64(-1)
		for j := range found {
			finding := found[j]
			absStart := s.base + finding.StartByte
			absEnd := s.base + finding.EndByte
			if absStart < state {
				continue
			}
			if !eof && absStart > s.totalRead-window {
				deferred = absStart
				break
			}
			if !lineComplete(newlines, s.base, absEnd, eof) {
				deferred = absStart
				break
			}

			s.locateFinding(&finding, newlines, windowRaw, absStart, absEnd)
			s.appendFinding(finding)
			if absEnd > state {
				state = absEnd
			}
		}

		if deferred >= 0 {
			if deferred > state {
				state = deferred
			}
			s.ruleStates[rule.RuleID] = state
			continue
		}
		next := s.nextStableStart(window, eof)
		if next > state {
			state = next
		}
		s.ruleStates[rule.RuleID] = state
	}

	s.trim(newlines)
	return nil
}

func (s *continuousScanner) nextStableStart(window int64, eof bool) int64 {
	if eof {
		return s.totalRead
	}
	next := s.totalRead - window + 1
	if next < 0 {
		return 0
	}
	return next
}

func (s *continuousScanner) locateFinding(
	finding *report.Finding,
	newlines []int,
	raw string,
	absStart int64,
	absEnd int64,
) {
	start := int(absStart - s.base)
	end := int(absEnd - s.base)
	loc := location(newlinePairs(newlines), raw, []int{start, end})
	finding.StartByte = absStart
	finding.EndByte = absEnd
	finding.StartLine = 1 + int(s.baseLines) + loc.startLine
	finding.EndLine = 1 + int(s.baseLines) + loc.endLine
	finding.StartColumn = loc.startColumn
	finding.EndColumn = loc.endColumn
	if loc.startLineIndex >= 0 && loc.endLineIndex >= loc.startLineIndex && loc.endLineIndex <= len(raw) {
		finding.Line = raw[loc.startLineIndex:loc.endLineIndex]
	}
}

func (s *continuousScanner) appendFinding(finding report.Finding) {
	key := streamFindingKey(finding)
	if _, ok := s.seen[key]; ok {
		return
	}
	s.seen[key] = struct{}{}
	s.findings = append(s.findings, finding)
}

func (s *continuousScanner) enforceLineLimit() error {
	lastNewline := bytes.LastIndexByte(s.buf, '\n')
	lineBytes := int64(len(s.buf))
	if lastNewline >= 0 {
		lineBytes -= int64(lastNewline + 1)
	}
	if lineBytes > s.opts.MaxLineBytes {
		return &StreamLimitError{
			File:     s.file.Path,
			Name:     "MaxLineBytes",
			Limit:    s.opts.MaxLineBytes,
			Observed: lineBytes,
		}
	}
	return nil
}

func (s *continuousScanner) trim(newlines []int) {
	minScan := s.totalRead
	for _, state := range s.ruleStates {
		if state < minScan {
			minScan = state
		}
	}
	if minScan <= s.base {
		return
	}
	local := int(minScan - s.base)
	if local > len(s.buf) {
		local = len(s.buf)
	}
	if local == 0 {
		return
	}

	start := sort.SearchInts(newlines, local)
	keep := 0
	if start > 0 {
		keep = newlines[start-1]
	}
	if keep <= 0 {
		return
	}

	dropped := s.buf[:keep]
	s.baseLines += int64(bytes.Count(dropped, []byte{'\n'}))
	s.base += int64(keep)
	copy(s.buf, s.buf[keep:])
	s.buf = s.buf[:len(s.buf)-keep]
}

func (s *continuousScanner) discardAll() {
	if len(s.buf) == 0 {
		return
	}
	s.baseLines += int64(bytes.Count(s.buf, []byte{'\n'}))
	s.base += int64(len(s.buf))
	s.buf = s.buf[:0]
}

func (s *continuousScanner) notePeak() {
	if len(s.buf) > s.stats.PeakBufferBytes {
		s.stats.PeakBufferBytes = len(s.buf)
	}
	if cap(s.buf) > s.stats.PeakBufferCapacity {
		s.stats.PeakBufferCapacity = cap(s.buf)
	}
}

func (d *Detector) streamPathSkipped(fragment Fragment) bool {
	if fragment.FilePath != "" &&
		(fragment.FilePath == d.Config.Path || (d.baselinePath != "" && fragment.FilePath == d.baselinePath)) {
		return true
	}
	logger := logging.With().Str("path", fragment.FilePath).Logger()
	isAllowed, event := checkCommitOrPathAllowed(logger, fragment, d.Config.Allowlists)
	if isAllowed {
		event.Msg("skipping file: global allowlist")
	}
	return isAllowed
}

func finalizeStreamFindings(findings []report.Finding, redact uint) []report.Finding {
	deduped := dedupeStreamFindings(findings)
	return filter(deduped, redact)
}

func dedupeStreamFindings(findings []report.Finding) []report.Finding {
	seen := make(map[string]struct{}, len(findings))
	out := make([]report.Finding, 0, len(findings))
	for _, finding := range findings {
		key := streamFindingKey(finding)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, finding)
	}
	return out
}

func streamFindingKey(finding report.Finding) string {
	if finding.LocationPrecision == "file" {
		return finding.File + "\x00" + finding.RuleID + "\x00file"
	}
	return finding.File + "\x00" +
		finding.RuleID + "\x00" +
		strconv.FormatInt(finding.StartByte, 10) + "\x00" +
		strconv.FormatInt(finding.EndByte, 10)
}

func sortStreamFindings(findings []report.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.StartByte != b.StartByte {
			return a.StartByte < b.StartByte
		}
		if a.EndByte != b.EndByte {
			return a.EndByte < b.EndByte
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Secret < b.Secret
	})
}

func hasRuleKeyword(lower string, keywords []string) bool {
	if len(keywords) == 0 {
		return true
	}
	for _, keyword := range keywords {
		if strings.Contains(lower, strings.ToLower(keyword)) {
			return true
		}
	}
	return false
}

func findAllNewlines(data []byte) []int {
	var positions []int
	for offset := 0; ; {
		i := bytes.IndexByte(data[offset:], '\n')
		if i < 0 {
			return positions
		}
		positions = append(positions, offset+i)
		offset += i + 1
	}
}

func newlinePairs(newlines []int) [][]int {
	pairs := make([][]int, len(newlines))
	for i, position := range newlines {
		pairs[i] = []int{position, position + 1}
	}
	return pairs
}

func lineComplete(newlines []int, base int64, end int64, eof bool) bool {
	if eof {
		return true
	}
	endLocal := int(end - base)
	i := sort.SearchInts(newlines, endLocal)
	return i < len(newlines)
}

func displayStreamPath(path string) string {
	if path == "" {
		return "<reader>"
	}
	return path
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
