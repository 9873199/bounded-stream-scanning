package contract
import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "os"
 "strings"
 "testing"
 "github.com/zricethezav/gitleaks/v8/config"
 "github.com/zricethezav/gitleaks/v8/detect"
 "github.com/zricethezav/gitleaks/v8/regexp"
)
func detector(pattern string,keywords ...string)*detect.Detector{
 rule:=config.Rule{RuleID:"local-fixture",Regex:regexp.MustCompile(pattern),Keywords:keywords}
 cfg:=config.Config{Rules:map[string]config.Rule{rule.RuleID:rule},OrderedRules:[]string{rule.RuleID},Keywords:map[string]struct{}{}}
 for _,k:=range keywords{cfg.Keywords[strings.ToLower(k)]=struct{}{}}
 d:=detect.NewDetector(cfg);d.Redact=100;return d
}
func opts(size int)detect.StreamOptions{return detect.StreamOptions{BufferSize:size,MaxMatchLength:64,ContextBytes:4,MaxLineBytes:4096}}
func TestEveryCutMatchesFullScan(t *testing.T){
 data:=[]byte("prefix KEY_ABCD\r\nutf8=你好 KEY_WXYZ end")
 for size:=1;size<=len(data);size++{d:=detector(`KEY_[A-Z]{4}`);whole:=d.DetectContext(context.Background(),detect.Fragment{Raw:string(data),FilePath:"sample",StartLine:1,NoDecode:true,TrackSpans:true});stream,err:=d.DetectReaderStream(context.Background(),"sample",bytes.NewReader(data),opts(size));if err!=nil{t.Fatal(err)};if len(stream.Findings)!=len(whole){t.Fatalf("size %d count mismatch",size)};for i,f:=range whole{if stream.Findings[i].StartByte!=f.StartByte||stream.Findings[i].EndByte!=f.EndByte{t.Fatalf("size %d span mismatch",size)}}}
}
func TestDelayedGlobalKeywordPreservesEarlierMatch(t *testing.T){
 data:=[]byte("KEY_ABCD\n"+strings.Repeat("padding line\n",40)+"late-marker\n")
 d:=detector(`KEY_[A-Z]{4}`,"late-marker");whole:=d.DetectContext(context.Background(),detect.Fragment{Raw:string(data),FilePath:"sample",StartLine:1,NoDecode:true,TrackSpans:true});rules:=d.StreamRuleStatuses(opts(17));stream,err:=d.DetectReaderStream(context.Background(),"sample",bytes.NewReader(data),opts(17));if err!=nil{t.Fatal(err)}
 result:=map[string]any{"whole_file_findings":len(whole),"stream_findings":len(stream.Findings),"stream_status":stream.Status,"rule_eligible":rules[0].Eligible,"source_bytes":len(data),"keyword_distance":bytes.Index(data,[]byte("late-marker")),"bytes_read":stream.Stats.BytesRead}
 out,_:=json.MarshalIndent(result,"","  ");if err:=os.WriteFile("delayed-keyword-result.json",out,0600);err!=nil{t.Fatal(err)}
 if len(whole)!=1{t.Fatal("positive full-file control failed")};if len(stream.Findings)!=len(whole){t.Fatalf("whole-file=%d stream=%d while status=%s and rule eligible=%v",len(whole),len(stream.Findings),stream.Status,rules[0].Eligible)}
}
func TestDuplicateTextRetainsDistinctSpans(t *testing.T){d:=detector(`KEY_[A-Z]{4}`);r,err:=d.DetectReaderStream(context.Background(),"a",strings.NewReader("KEY_ABCD\nKEY_ABCD"),opts(3));if err!=nil{t.Fatal(err)};if len(r.Findings)!=2||r.Findings[0].StartByte==r.Findings[1].StartByte{t.Fatal("duplicate text merged")}}
func TestFileBoundariesStayIndependent(t *testing.T){d:=detector(`KEY_[A-Z]{4}`);r,err:=d.DetectStream(context.Background(),[]detect.StreamFile{{Path:"a",Reader:strings.NewReader("KEY_ABCD")},{Path:"b",Reader:strings.NewReader("KEY_ABCD")}},opts(2));if err!=nil{t.Fatal(err)};if len(r.Findings)!=2{t.Fatal("file identity lost")}}
type countReader struct{reads int}
func(r *countReader)Read(p []byte)(int,error){r.reads++;return 0,io.EOF}
func TestUnboundedRuleRejectedBeforeRead(t *testing.T){d:=detector(`KEY_[A-Z]+`);reader:=&countReader{};r,err:=d.DetectReaderStream(context.Background(),"x",reader,opts(5));if !errors.Is(err,detect.ErrStreamUnsupported)||r.Status!=detect.StreamStatusRejected||reader.reads!=0{t.Fatal("unbounded rule not rejected before read")}}
func TestCancelledScanIsPartial(t *testing.T){ctx,cancel:=context.WithCancel(context.Background());cancel();d:=detector(`KEY_[A-Z]{4}`);r,err:=d.DetectReaderStream(ctx,"x",strings.NewReader("KEY_ABCD"),opts(2));if !errors.Is(err,context.Canceled)||r.Status!=detect.StreamStatusPartial{t.Fatal("cancelled input reported complete")}}
func TestDefaultOutputRedactsSecret(t *testing.T){d:=detector(`KEY_[A-Z]{4}`);r,err:=d.DetectReaderStream(context.Background(),"x",strings.NewReader("KEY_ABCD"),opts(2));if err!=nil||len(r.Findings)!=1{t.Fatal(err)};encoded,_:=json.Marshal(r.Findings);if bytes.Contains(encoded,[]byte("KEY_ABCD")){t.Fatal("raw matched text remains in report")}}
func TestWorkingBufferRemainsBounded(t *testing.T){d:=detector(`KEY_[A-Z]{4}`);data:=strings.Repeat(strings.Repeat("x",63)+"\n",1000);r,err:=d.DetectReaderStream(context.Background(),"x",strings.NewReader(data),opts(256));if err!=nil{t.Fatal(err)};if r.Stats.BytesRead!=int64(len(data))||r.Stats.PeakBufferCapacity>8192{t.Fatalf("working buffer exceeds bound: %+v",r.Stats)}}
