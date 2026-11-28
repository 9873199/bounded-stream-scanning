package detect

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/regexp"
	"github.com/zricethezav/gitleaks/v8/report"
)

const streamTestSecretPattern = `secret=[A-Za-z0-9]{12}`

func streamTestRule() config.Rule {
	return config.Rule{
		RuleID:      "bounded-secret",
		Regex:       regexp.MustCompile(streamTestSecretPattern),
		Keywords:    []string{"secret="},
		Tags:        []string{"test"},
		SecretGroup: 0,
	}
}

func newStreamTestDetector(t *testing.T, rules ...config.Rule) *Detector {
	t.Helper()
	cfg := config.Config{
		Rules:        make(map[string]config.Rule, len(rules)),
		Keywords:     make(map[string]struct{}),
		OrderedRules: make([]string, 0, len(rules)),
	}
	for _, rule := range rules {
		cfg.Rules[rule.RuleID] = rule
		cfg.OrderedRules = append(cfg.OrderedRules, rule.RuleID)
		for _, keyword := range rule.Keywords {
			cfg.Keywords[strings.ToLower(keyword)] = struct{}{}
		}
	}
	return NewDetector(cfg)
}

func streamTestOptions(size int) StreamOptions {
	return StreamOptions{
		BufferSize:     size,
		MaxMatchLength: 64,
		ContextBytes:   4,
		MaxLineBytes:   4096,
	}
}

func wholeFileFindings(t *testing.T, detector *Detector, path string, data []byte, decode bool) []report.Finding {
	t.Helper()
	fragment := Fragment{
		Raw:        string(data),
		FilePath:   path,
		StartLine:  1,
		TrackSpans: true,
		NoDecode:   !decode,
	}
	findings := detector.detectContext(context.Background(), fragment)
	findings = finalizeStreamFindings(findings, 100)
	sortStreamFindings(findings)
	return findings
}

type maxReadReader struct {
	r   io.Reader
	max int
}

func (r *maxReadReader) Read(p []byte) (int, error) {
	if len(p) > r.max {
		p = p[:r.max]
	}
	return r.r.Read(p)
}

type countingReader struct {
	reads int
	r     io.Reader
}

func (r *countingReader) Read(p []byte) (int, error) {
	r.reads++
	return r.r.Read(p)
}

func TestDetectStreamAllSplitPointsMatchWholeFile(t *testing.T) {
	detector := newStreamTestDetector(t, streamTestRule())
	data := []byte("head\r\nsecret=AbCdEf123456\r\nmid é\nsecret=AbCdEf123456\nsecret=ZzYyXx987654\n")
	want := wholeFileFindings(t, detector, "sample.txt", data, false)
	require.Len(t, want, 3)

	for split := 0; split <= len(data); split++ {
		t.Run("split_"+itoa(split), func(t *testing.T) {
			reader := io.MultiReader(
				bytes.NewReader(data[:split]),
				bytes.NewReader(data[split:]),
			)
			result, err := detector.DetectStream(
				context.Background(),
				[]StreamFile{{Path: "sample.txt", Reader: reader}},
				streamTestOptions(len(data)+8),
			)
			require.NoError(t, err)
			require.Equal(t, StreamStatusComplete, result.Status)
			if diff := cmp.Diff(want, result.Findings, cmpopts.IgnoreUnexported(report.Finding{})); diff != "" {
				t.Fatalf("stream findings differ from whole-file baseline (-want +got):\n%s", diff)
			}
		})
	}
}

func TestDetectStreamShortReadsMatchWholeFile(t *testing.T) {
	detector := newStreamTestDetector(t, streamTestRule())
	data := []byte("a\nsecret=AbCdEf123456\nsecret=ZzYyXx987654\n")
	want := wholeFileFindings(t, detector, "short.txt", data, false)

	for maxRead := 1; maxRead <= len(data); maxRead++ {
		t.Run("max_read_"+itoa(maxRead), func(t *testing.T) {
			reader := &maxReadReader{r: bytes.NewReader(data), max: maxRead}
			result, err := detector.DetectStream(
				context.Background(),
				[]StreamFile{{Path: "short.txt", Reader: reader}},
				streamTestOptions(3),
			)
			require.NoError(t, err)
			assert.Equal(t, StreamStatusComplete, result.Status)
			assert.Equal(t, want, result.Findings)
		})
	}
}

func TestDetectStreamRepeatedSecretUsesByteIntervals(t *testing.T) {
	detector := newStreamTestDetector(t, streamTestRule())
	data := []byte("secret=AbCdEf123456\nsecret=AbCdEf123456\n")
	want := wholeFileFindings(t, detector, "repeat.txt", data, false)
	require.Len(t, want, 2)
	require.NotEqual(t, want[0].StartByte, want[1].StartByte)

	result, err := detector.DetectStream(
		context.Background(),
		[]StreamFile{{Path: "repeat.txt", Reader: bytes.NewReader(data)}},
		streamTestOptions(5),
	)
	require.NoError(t, err)
	assert.Equal(t, want, result.Findings)
	assert.NotEqual(t, result.Findings[0].StartByte, result.Findings[1].StartByte)
}

func TestDetectStreamRulesHaveIndependentFrontiers(t *testing.T) {
	detector := newStreamTestDetector(t,
		config.Rule{
			RuleID:   "broad",
			Regex:    regexp.MustCompile(`BEGIN.{0,20}END`),
			Keywords: []string{"BEGIN"},
		},
		config.Rule{
			RuleID:   "narrow",
			Regex:    regexp.MustCompile(`inner=[A-Z]{4}`),
			Keywords: []string{"inner="},
		},
	)
	data := []byte("BEGIN--inner=ABCD--END\n")
	want := wholeFileFindings(t, detector, "frontiers.txt", data, false)
	require.Len(t, want, 2)

	opts := streamTestOptions(3)
	opts.MaxMatchLength = 128
	result, err := detector.DetectReaderStream(
		context.Background(),
		"frontiers.txt",
		&maxReadReader{r: bytes.NewReader(data), max: 3},
		opts,
	)
	require.NoError(t, err)
	assert.Equal(t, want, result.Findings)
}

func TestDetectStreamPathOnlyRuleIsEligible(t *testing.T) {
	detector := newStreamTestDetector(t, config.Rule{
		RuleID: "pem-path",
		Path:   regexp.MustCompile(`\.pem$`),
	})
	result, err := detector.DetectReaderStream(
		context.Background(),
		"private.pem",
		strings.NewReader("not read for matching\n"),
		streamTestOptions(4),
	)
	require.NoError(t, err)
	require.Len(t, result.Findings, 1)
	assert.Equal(t, "file", result.Findings[0].LocationPrecision)
	assert.Equal(t, "pem-path", result.Findings[0].RuleID)
}

func TestDetectStreamFileBoundaryResetsCarry(t *testing.T) {
	detector := newStreamTestDetector(t, config.Rule{
		RuleID:   "twelve",
		Regex:    regexp.MustCompile(`secret=[A-Z]{12}`),
		Keywords: []string{"secret="},
	})
	files := []StreamFile{
		{Path: "a.txt", Reader: strings.NewReader("secret=ABCDEF")},
		{Path: "b.txt", Reader: strings.NewReader("GHIJKLM\n")},
	}
	result, err := detector.DetectStream(context.Background(), files, streamTestOptions(2))
	require.NoError(t, err)
	assert.Equal(t, StreamStatusComplete, result.Status)
	assert.Empty(t, result.Findings)
}

func TestDetectStreamTwoFilesAtSameOffsetStayDistinct(t *testing.T) {
	detector := newStreamTestDetector(t, streamTestRule())
	data := []byte("secret=AbCdEf123456\n")
	result, err := detector.DetectStream(
		context.Background(),
		[]StreamFile{
			{Path: "one.txt", Reader: bytes.NewReader(data)},
			{Path: "two.txt", Reader: bytes.NewReader(data)},
		},
		streamTestOptions(4),
	)
	require.NoError(t, err)
	require.Len(t, result.Findings, 2)
	assert.Equal(t, result.Findings[0].StartByte, result.Findings[1].StartByte)
	assert.NotEqual(t, result.Findings[0].File, result.Findings[1].File)
}

func TestDetectStreamCRLFUTF8AndInvalidBytes(t *testing.T) {
	detector := newStreamTestDetector(t, streamTestRule())
	crlf := []byte("head\r\nsecret=AbCdEf123456\r\n")
	utf8Data := []byte("éé:secret=AbCdEf123456\n")
	invalid := []byte("\xff\xfe secret=AbCdEf123456\n")

	crlfResult, err := detector.DetectReaderStream(context.Background(), "crlf.txt", bytes.NewReader(crlf), streamTestOptions(3))
	require.NoError(t, err)
	require.Len(t, crlfResult.Findings, 1)
	assert.Equal(t, 2, crlfResult.Findings[0].StartLine)
	assert.Equal(t, 2, crlfResult.Findings[0].StartColumn)
	assert.Equal(t, 20, crlfResult.Findings[0].EndColumn)
	assert.Equal(t, int64(bytes.Index(crlf, []byte("secret="))), crlfResult.Findings[0].StartByte)
	assert.Equal(t, int64(bytes.Index(crlf, []byte("secret=")))+int64(len("secret=AbCdEf123456")), crlfResult.Findings[0].EndByte)

	utf8Result, err := detector.DetectReaderStream(context.Background(), "utf8.txt", bytes.NewReader(utf8Data), streamTestOptions(2))
	require.NoError(t, err)
	require.Len(t, utf8Result.Findings, 1)
	assert.Equal(t, 6, utf8Result.Findings[0].StartColumn)
	assert.Equal(t, 24, utf8Result.Findings[0].EndColumn)
	assert.Equal(t, int64(bytes.Index(utf8Data, []byte("secret="))), utf8Result.Findings[0].StartByte)

	invalidResult, err := detector.DetectReaderStream(context.Background(), "invalid.txt", bytes.NewReader(invalid), streamTestOptions(2))
	require.NoError(t, err)
	require.Len(t, invalidResult.Findings, 1)
	assert.Equal(t, 4, invalidResult.Findings[0].StartColumn)
	assert.Equal(t, 22, invalidResult.Findings[0].EndColumn)
	assert.Equal(t, int64(bytes.Index(invalid, []byte("secret="))), invalidResult.Findings[0].StartByte)
}

func TestDetectStreamFinalChunkWithoutNewline(t *testing.T) {
	detector := newStreamTestDetector(t, streamTestRule())
	data := []byte("first line\nsecret=AbCdEf123456")
	reader := io.MultiReader(bytes.NewReader(data[:7]), bytes.NewReader(data[7:]))
	result, err := detector.DetectReaderStream(context.Background(), "final.txt", reader, streamTestOptions(3))
	require.NoError(t, err)
	require.Equal(t, StreamStatusComplete, result.Status)
	require.Len(t, result.Findings, 1)
	finding := result.Findings[0]
	assert.Equal(t, 2, finding.StartLine)
	assert.Equal(t, int64(bytes.Index(data, []byte("secret="))), finding.StartByte)
	assert.Equal(t, int64(len(data)), finding.EndByte)
	assert.Equal(t, "\nREDACTED", finding.Line)

	want := wholeFileFindings(t, detector, "final.txt", data, false)
	require.Len(t, want, 1)
	if diff := cmp.Diff(want, result.Findings,
		cmpopts.IgnoreFields(report.Finding{}, "Line"),
		cmpopts.IgnoreUnexported(report.Finding{}),
	); diff != "" {
		t.Fatalf("final-line finding differs except for fragment-local Line (-want +got):\n%s", diff)
	}
}

func TestDetectStreamLongLineAndMemoryBound(t *testing.T) {
	detector := newStreamTestDetector(t, streamTestRule())
	line := "prefix " + strings.Repeat("x", 8192) + " secret=AbCdEf123456\n"
	data := []byte(strings.Repeat(line, 16))

	opts := StreamOptions{
		BufferSize:     97,
		MaxMatchLength: 64,
		ContextBytes:   4,
		MaxLineBytes:   16384,
	}
	reader := &maxReadReader{r: bytes.NewReader(data), max: 17}
	result, err := detector.DetectReaderStream(context.Background(), "long.txt", reader, opts)
	require.NoError(t, err)
	require.Equal(t, StreamStatusComplete, result.Status)
	require.Len(t, result.Findings, 16)

	maxWindow := int64(19 + opts.ContextBytes)
	maxBuffered := int64(opts.BufferSize) + opts.MaxLineBytes + maxWindow
	assert.LessOrEqual(t, int64(result.Stats.PeakBufferBytes), maxBuffered)
	assert.LessOrEqual(t, int64(result.Stats.PeakBufferCapacity), 2*maxBuffered)
	assert.Equal(t, int64(len(data)), result.Stats.BytesRead)

	maxChunks := int64(len(data))/int64(opts.BufferSize) + 2
	maxRegexBytes := result.Stats.BytesRead + maxChunks*maxWindow
	assert.LessOrEqual(t, result.Stats.RegexBytes, maxRegexBytes)
}

func TestDetectStreamLineLimitIsPartialAndExplicit(t *testing.T) {
	detector := newStreamTestDetector(t, streamTestRule())
	data := []byte(strings.Repeat("x", 128) + "\n")
	opts := StreamOptions{
		BufferSize:     7,
		MaxMatchLength: 64,
		ContextBytes:   4,
		MaxLineBytes:   32,
	}
	result, err := detector.DetectReaderStream(context.Background(), "long-line.txt", bytes.NewReader(data), opts)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrStreamLimit))
	assert.Equal(t, StreamStatusPartial, result.Status)
}

func TestDetectStreamReadFailureIsPartial(t *testing.T) {
	detector := newStreamTestDetector(t, streamTestRule())
	data := []byte("secret=AbCdEf123456\n" + strings.Repeat("x\n", 100))
	reader := io.MultiReader(bytes.NewReader(data), iotest.ErrReader(errors.New("boom")))
	result, err := detector.DetectReaderStream(context.Background(), "fail.txt", reader, streamTestOptions(8))
	require.Error(t, err)
	assert.Equal(t, StreamStatusPartial, result.Status)
	require.Len(t, result.Findings, 1)
	assert.Equal(t, "REDACTED", result.Findings[0].Secret)
}

func TestDetectStreamCancellationIsPartial(t *testing.T) {
	detector := newStreamTestDetector(t, streamTestRule())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result, err := detector.DetectReaderStream(
		ctx,
		"cancel.txt",
		strings.NewReader("secret=AbCdEf123456\n"),
		streamTestOptions(8),
	)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, StreamStatusPartial, result.Status)
}

func TestDetectStreamRedactsByDefault(t *testing.T) {
	detector := newStreamTestDetector(t, streamTestRule())
	data := []byte("secret=AbCdEf123456\n")
	result, err := detector.DetectReaderStream(context.Background(), "redact.txt", bytes.NewReader(data), streamTestOptions(4))
	require.NoError(t, err)
	require.Len(t, result.Findings, 1)
	assert.Equal(t, "REDACTED", result.Findings[0].Secret)
	assert.Equal(t, "REDACTED", result.Findings[0].Match)
	assert.Equal(t, "REDACTED", result.Findings[0].Line)

	opts := streamTestOptions(4)
	opts.DisableRedaction = true
	result, err = detector.DetectReaderStream(context.Background(), "redact.txt", bytes.NewReader(data), opts)
	require.NoError(t, err)
	require.Len(t, result.Findings, 1)
	assert.Equal(t, "secret=AbCdEf123456", result.Findings[0].Secret)
}

func TestDetectStreamRejectsUnboundedAndContextDependentRules(t *testing.T) {
	required := &config.Required{RuleID: "bounded-secret"}
	detector := newStreamTestDetector(t,
		streamTestRule(),
		config.Rule{
			RuleID:   "unbounded",
			Regex:    regexp.MustCompile(`secret=[A-Za-z0-9]+`),
			Keywords: []string{"secret="},
		},
		config.Rule{
			RuleID: "anchored",
			Regex:  regexp.MustCompile(`^secret=[A-Za-z0-9]{12}$`),
		},
		config.Rule{
			RuleID:        "composite",
			Regex:         regexp.MustCompile(`secret=[A-Za-z0-9]{12}`),
			RequiredRules: []*config.Required{required},
		},
	)

	statuses := detector.StreamRuleStatuses(streamTestOptions(8))
	byID := make(map[string]StreamRuleStatus, len(statuses))
	for _, status := range statuses {
		byID[status.RuleID] = status
	}
	assert.True(t, byID["bounded-secret"].Eligible)
	assert.Equal(t, int64(len("secret=AbCdEf123456")), byID["bounded-secret"].MaxMatchLength)
	assert.False(t, byID["unbounded"].Eligible)
	assert.Contains(t, byID["unbounded"].Reason, "unbounded")
	assert.False(t, byID["anchored"].Eligible)
	assert.Contains(t, byID["anchored"].Reason, "context")
	assert.False(t, byID["composite"].Eligible)
	assert.Contains(t, byID["composite"].Reason, "required")

	reader := &countingReader{r: strings.NewReader("secret=AbCdEf123456\n")}
	result, err := detector.DetectReaderStream(context.Background(), "reject.txt", reader, streamTestOptions(8))
	require.ErrorIs(t, err, ErrStreamUnsupported)
	assert.Equal(t, StreamStatusRejected, result.Status)
	assert.Zero(t, reader.reads)
}

func TestDetectStreamRejectsOverConfiguredMatchLength(t *testing.T) {
	detector := newStreamTestDetector(t, streamTestRule())
	opts := streamTestOptions(8)
	opts.MaxMatchLength = 10

	result, err := detector.DetectReaderStream(
		context.Background(),
		"too-long.txt",
		strings.NewReader("secret=AbCdEf123456\n"),
		opts,
	)
	require.ErrorIs(t, err, ErrStreamUnsupported)
	assert.Equal(t, StreamStatusRejected, result.Status)
}

func TestDetectStreamWholeFileDecodePreservesOriginalSpan(t *testing.T) {
	detector := newStreamTestDetector(t, config.Rule{
		RuleID:      "decoded-secret",
		Regex:       regexp.MustCompile(`secret=([A-Za-z0-9]{12})`),
		SecretGroup: 1,
		Keywords:    []string{"secret="},
	})
	detector.MaxDecodeDepth = 4

	decoded := []byte("secret=AbCdEf123456")
	encoded := base64.StdEncoding.EncodeToString(decoded)
	data := []byte("prefix " + encoded + " suffix\n")

	opts := streamTestOptions(5)
	opts.Mode = StreamModeWholeFile
	opts.MaxWholeFileBytes = 1 << 20
	result, err := detector.DetectReaderStream(context.Background(), "encoded.txt", bytes.NewReader(data), opts)
	require.NoError(t, err)
	require.Equal(t, StreamStatusComplete, result.Status)
	require.Len(t, result.Findings, 1)
	finding := result.Findings[0]

	assert.Equal(t, "encoded-span", finding.LocationPrecision)
	assert.Equal(t, int64(bytes.Index(data, []byte(encoded))), finding.StartByte)
	assert.Equal(t, int64(bytes.Index(data, []byte(encoded))+len(encoded)), finding.EndByte)
	assert.Contains(t, finding.Tags, "decoded:base64")
	assert.Equal(t, "REDACTED", finding.Secret)
	assert.LessOrEqual(t, int64(result.Stats.PeakBufferBytes), opts.MaxWholeFileBytes)
	assert.LessOrEqual(t, int64(result.Stats.PeakBufferCapacity), 2*opts.MaxWholeFileBytes)

	want := wholeFileFindings(t, detector, "encoded.txt", data, true)
	if diff := cmp.Diff(want, result.Findings, cmpopts.IgnoreUnexported(report.Finding{})); diff != "" {
		t.Fatalf("whole-file stream differs from one-shot (-want +got):\n%s", diff)
	}

	counting := &countingReader{r: bytes.NewReader(data)}
	continuous, err := detector.DetectReaderStream(context.Background(), "encoded.txt", counting, streamTestOptions(8))
	require.ErrorIs(t, err, ErrStreamUnsupported)
	assert.Equal(t, StreamStatusRejected, continuous.Status)
	assert.Zero(t, counting.reads)
}

func TestDetectStreamWholeFileLimitIsPartial(t *testing.T) {
	detector := newStreamTestDetector(t, streamTestRule())
	detector.MaxDecodeDepth = 1
	opts := streamTestOptions(4)
	opts.Mode = StreamModeWholeFile
	opts.MaxWholeFileBytes = 5

	result, err := detector.DetectReaderStream(
		context.Background(),
		"too-big.txt",
		strings.NewReader("secret=AbCdEf123456\n"),
		opts,
	)
	require.ErrorIs(t, err, ErrStreamLimit)
	assert.Equal(t, StreamStatusPartial, result.Status)
}

func itoa(value int) string {
	return strconv.Itoa(value)
}
