package ui

// The write request card – the approval screen. Its job is that the person
// sees exactly what will run, and as many requests at once as fit:
//
//   - one header line: target with its kind, the requester only when it is
//     somebody else (an administrator's view of everybody), the state; a
//     blocked approval as one alert line;
//   - the agent's reason and the verbatim content of every step in labelled,
//     bordered "paper" blocks that never use badge or alert styles, so text
//     imitating the gate's UI is visibly quoted data. Content is monospace,
//     whitespace preserved, long lines wrapped, ligatures off, never cut: a
//     block of more than longLines lines is shown in a scroll box about
//     longLines lines high with a note above it saying how many lines it has
//     (the whole text is in the page either way). The prefix fixed by policy
//     is marked (tint and dashed underline) with a one-line legend;
//   - a put_file step as one quoted summary line (path at commit → dest) and
//     a "View diff" disclosure right below it, so it is one click away from
//     the approve button;
//   - one row with a "Details" disclosure (times, full hash, request id,
//     session, filter, passkey requirement, the put_file facts and full new
//     content, the note for a rejection) and the decision: Reject (outlined)
//     before Approve (solid green) in DOM order, separate forms, apart from
//     each other; a blocked request has no approve form at all.
//
// The request's own page (Detail) renders the same card with every
// disclosure open. Every <pre> starts with a newline: the HTML parser drops
// one newline right after <pre>, so a command that itself begins with a
// newline is shown with it.
const rwCard = `{{define "rwtitle"}}{{if eq .Kind "http"}}{{icon "globe"}}{{else}}{{icon "terminal"}}{{end}}<span class="vh">Write request to </span><span class="tname">{{.Target}}</span>{{end}}
{{- define "steplabel"}}{{if .Put}}{{icon "file-text"}}{{else if .HTTP}}{{icon "globe"}}{{else}}{{icon "terminal"}}{{end}}{{if gt .Total 1}}<span class="step-no">{{.N}}/{{.Total}}</span>{{end}}{{if .Put}}put_file{{else if .HTTP}}http{{else}}ssh{{end}}{{end}}
{{- define "longnote"}}{{if .Long}}<p class="long-note">{{icon "arrow-down"}}<span><strong>Long content: {{.Lines}} lines in total.</strong> Shown in a scrollable box – scroll inside it to read all of it.</span></p>{{end}}{{end}}
{{- define "wholenote"}}{{if .Whole}}<p class="long-note">{{icon "arrow-down"}}<span><strong>Only the beginning is shown here.</strong> <a href="{{.Whole}}">All of it is on the request's own page</a>.</span></p>{{end}}{{end}}
{{- define "decision"}}{{if .DecidedBy}}<p class="rw-decision">{{if eq .State "rejected"}}{{icon "ban"}}Rejected{{else}}{{icon "check"}}Approved{{end}} by <strong>{{.DecidedBy}}</strong> at <span class="time">{{lt .DecidedAt}}</span>{{if .DecidedWith}} – {{.DecidedWith}}{{end}}</p>
{{else if eq .State "expired"}}<p class="rw-decision">{{icon "hourglass"}}Nobody decided it in time; nothing was run.</p>
{{else if eq .State "undecided"}}<p class="rw-decision">{{icon "info"}}No decision is recorded: the gate stopped while the request was waiting, or it expired. Nothing was run.</p>{{end}}{{end}}
{{- define "rwcard"}}<article class="card rw{{if .Pending}} rw-pending{{end}}" aria-labelledby="rw-{{.ID}}-h" data-rid="{{.ID}}" data-state="{{.State}}" data-results="{{.ResultCount}}">
<div class="rw-head">{{if .Detail}}<h2 id="rw-{{.ID}}-h">{{template "rwtitle" .}}</h2>{{else}}<h3 id="rw-{{.ID}}-h">{{template "rwtitle" .}}</h3>{{end}}
{{template "badge" (badge "kind" .Kind)}}{{if not .Own}}<span class="requester">{{icon "user"}}<span class="vh">requested by </span>{{.Requester}}</span>{{end}}
<div class="badges">{{template "badge" (badge "state" .State)}}</div></div>
{{if .Blocked}}<div class="alert alert-warning alert-line" role="note">{{icon "lock"}}<div class="alert-body"><strong>This request cannot be approved now:</strong> {{.Blocked}}{{if .NeedsPasskey}} <a href="{{path "/passkeys"}}">Add a passkey</a>{{end}}{{if .ReadOnly}} <a href="{{path "/"}}#access-h">Unlock for writing</a> (UNLOCK – READ + WRITE under Your access), then approve here.{{end}}</div></div>{{end}}
<div class="agent agent-reason" role="group" aria-label="Reason, written by the agent">
<div class="agent-label">{{icon "message"}}Reason <span class="note note-wide">– written by the agent, not checked by the gate</span></div>
<p class="reason">{{.Reason}}</p></div>
{{template "decision" .}}
{{if .Partial}}<p class="muted small">{{icon "info"}}Recorded before the audit log held whole requests: HTTP headers and bodies, file contents and the end of long commands are missing.</p>{{end}}
{{range .Steps}}<section class="step" aria-label="Step {{.N}} of {{.Total}}">
{{if .Put}}{{template "putstep" .}}{{else}}
{{if .Prefix}}<p class="legend">{{icon "shield"}}<span class="fixed-sample">highlighted</span>: fixed by policy (rw filter {{.PrefixFilter}}), sent before the command</p>{{end}}
{{template "longnote" .}}<div class="agent"><div class="agent-label">{{template "steplabel" .}} <span class="note note-wide">– exactly what is sent{{if .Prefix}}; everything not highlighted was written by the agent{{else}}; written by the agent{{end}}</span></div>
{{if .Long}}<div class="scrollbox" tabindex="0" role="region" aria-label="Content of step {{.N}}, {{.Lines}} lines, scrollable">{{end}}<pre class="code">
{{if .Prefix}}<span class="fixed" title="fixed by policy (rw filter {{.PrefixFilter}})">{{.Prefix}}</span> {{end}}{{.Text}}</pre>{{if .Long}}</div>{{end}}</div>{{template "wholenote" .}}{{end}}
{{with .Result}}<div class="result">{{if .OK}}{{template "badge" (badge "result" "ok")}}{{else if .Unknown}}{{template "badge" (badge "result" "unknown")}}{{else}}{{template "badge" (badge "result" "failed")}}{{end}}{{if .Summary}} <span class="mono">{{.Summary}}</span>{{end}}{{if .Error}} <span class="wrap">{{.Error}}</span>{{end}}</div>
{{if .Output}}<div class="agent"><div class="agent-label">{{icon "file-text"}}Output <span class="note note-wide">– from the target, masked by the gate{{if .Truncated}}; truncated by the gate{{end}}</span></div><div class="output-scroll"><pre class="code">
{{.Output}}{{if .Truncated}}
… (truncated){{end}}</pre></div></div>{{template "wholenote" .}}{{end}}{{end}}
</section>{{end}}
<div class="rw-foot">
<details class="rw-details"{{if .Open}} open{{end}}><summary class="disclosure">{{icon "info"}}Details</summary>
<dl class="facts facts-compact">
<div><dt>Requested by</dt><dd>{{.Requester}}</dd></div>
<div><dt>Created</dt><dd><span class="time">{{lt .Created}}</span></dd></div>
{{if .Pending}}<div><dt>Expires</dt><dd><span class="time">{{lt .Expires}}</span></dd></div>{{end}}
{{if .Filters}}<div><dt>rw filter</dt><dd>{{range $i, $f := .Filters}}{{if $i}}, {{end}}<span class="mono">{{$f}}</span>{{end}}</dd></div>{{end}}
{{if or .Passkey .NeedsPasskey}}<div><dt>Approval</dt><dd>{{template "badge" (badge "passkey" "required")}}</dd></div>{{else if .CanApprove}}<div><dt>Approval</dt><dd>{{template "badge" (badge "passkey" "not-required")}}</dd></div>{{end}}
<div><dt>Request</dt><dd><a class="rw-id" href="{{path "/rw/"}}{{.ID}}">{{.ID}}</a></dd></div>
{{if .Session}}<div><dt>Agent session</dt><dd class="mono">{{printf "%.8s" .Session}}</dd></div>{{end}}
{{if .Source}}<div><dt>Submitted from</dt><dd class="mono">{{.Source}}</dd></div>{{end}}
{{if .Hash}}<div class="full"><dt>Content hash (sha256)</dt><dd class="mono">{{.Hash}}</dd></div>{{end}}
{{if .Note}}<div class="full"><dt>Note with the decision</dt><dd><span class="excerpt">{{.Note}}</span></dd></div>{{end}}
</dl>
{{range .Steps}}{{if .Put}}{{template "putfacts" .}}{{end}}{{end}}
{{if .CanReject}}<div class="field note-field"><label for="note-{{.ID}}">Note for the agent when you reject <span class="muted">(optional)</span></label><input id="note-{{.ID}}" name="note" form="rej-{{.ID}}" maxlength="2000" autocomplete="off"><p class="help">Sent with <strong>Reject</strong>; rejecting without a note is fine.</p></div>{{end}}
</details>
{{if or .CanApprove .CanReject}}<div class="actions">
{{if and .CanApprove .HasPut}}<p class="act-note">{{icon "file-text"}}Approving also writes the file shown above – its diff is one click away under “View diff”.</p>{{end}}
{{if .CanReject}}<form id="rej-{{.ID}}" class="act act-reject" method="post" action="{{path "/rw/"}}{{.ID}}/reject"><input type="hidden" name="csrf" value="{{.CSRF}}">{{if not .Detail}}<input type="hidden" name="back" value="dash">{{end}}<button class="btn-danger-outline btn-act">{{icon "x"}}Reject</button></form>{{end}}
{{if and .CanApprove .Passkey}}<form id="pk-{{.ID}}" class="act act-approve" method="post" action="{{path "/rw/"}}{{.ID}}/approve"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="hash" value="{{.Hash}}">{{if not .Detail}}<input type="hidden" name="back" value="dash">{{end}}<input type="hidden" name="passkey" value=""><input type="hidden" name="prf" value="">
{{if .NeedsOTP}}<div class="field"><label for="otp-{{.ID}}">One-time password</label><input id="otp-{{.ID}}" class="otp" name="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6,8}" maxlength="8" size="8" required aria-describedby="otp-help-{{.ID}}"><p id="otp-help-{{.ID}}" class="help">The write key of this target is loaded from Passbolt for this request only: enter the code from your own Passbolt, then approve with your passkey.</p></div>{{end}}
<button type="button" class="btn-approve btn-act" data-passkey-approve data-form="pk-{{.ID}}" data-begin="{{path "/rw/"}}{{.ID}}/approve/begin" data-field="passkey">{{icon "key"}}Approve with passkey</button>
<span class="status-line" data-status role="status" aria-live="polite"></span>
<noscript><span class="status-line">Approving this request needs your passkey, and a passkey approval needs JavaScript – enable it for this page.</span></noscript></form>
{{else if .CanApprove}}<form class="act act-approve" method="post" action="{{path "/rw/"}}{{.ID}}/approve"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="hash" value="{{.Hash}}">{{if not .Detail}}<input type="hidden" name="back" value="dash">{{end}}<button class="btn-approve btn-act">{{icon "check"}}Approve and run</button></form>{{end}}
</div>{{end}}
</div>
</article>{{end}}` + putStep

// putStep is a put_file step in the card: what the agent named, as one
// quoted line (path at commit → destination), and right below it a
// disclosure with the difference current → new – or, where there is no
// difference to read, the full new content, open. putFacts (in the card's
// details) holds what the gate established and the full new content.
//
// The current file and the new content are data from the target and from
// git: quoted blocks labelled by origin; removed / added lines carry a −/+
// gutter and a colour. The full new content is byte-exact in one <pre>.
const putStep = `{{define "putstep"}}{{$s := .}}{{with .Put}}<div class="agent" role="group" aria-label="File named by the agent">
<div class="agent-label">{{template "steplabel" $s}} <span class="note note-wide">– file named by the agent; the gate fetched the content from git itself</span></div>
<p class="put-summary"><span class="mono">{{.Path}}</span> <span class="put-sep">at</span> <span class="mono">{{printf "%.12s" .Commit}}</span> <span class="put-sep">→</span> <span class="mono">{{.Dest}}</span></p></div>
{{if .Released}}<p class="muted small">The content of this request is no longer held in memory (released when the request ended); the audit log has it – open the request from History.</p>
{{else if .FullOpen}}<details class="full-content" open><summary class="disclosure">{{icon "file-text"}}New content {{template "putchange" .}}<span class="muted small">{{if .TooLarge}}too many changes for a diff{{else if .Identical}}no visible difference (masking hid it){{else if .FromLog}}from the audit log{{else}}the current file is binary or too large to show{{end}}</span></summary>
{{if .TooLarge}}<p class="diff-empty">Too many changes to show a difference – review the full new content below.</p>
{{else if .Identical}}<p class="diff-empty">No difference is visible because masking hid it – review the full new content below.</p>
{{else if .FromLog}}{{if not .New}}<p class="diff-empty">It replaced a file of {{.OldSize}}; the log keeps only the hash of that one (under Details).</p>{{end}}
{{else}}<p class="diff-empty">The current file ({{.OldSize}}) is binary or too large to show as text; it will be replaced by the new content below.</p>{{end}}
{{template "fullcontent" $s}}</details>
{{else}}<details class="diff-disclosure"{{if $s.Open}} open{{end}}><summary class="disclosure">{{icon "file-text"}}View diff {{template "putchange" .}}<span class="diff-stat"><span class="diff-add-n">+{{.Added}}</span> <span class="diff-del-n">−{{.Removed}}</span><span class="vh"> lines</span></span></summary>
{{if .OldMasked}}<p class="legend">{{icon "shield"}}Values matching stored secrets are hidden in the current file as <span class="diff-masked">«masked:…»</span>; on those lines the difference is approximate.</p>{{end}}
<div class="agent" role="group" aria-label="Changes from the current file to the new content">
<div class="agent-label">{{icon "file-text"}}Changes <span class="note note-wide">– lines marked - are on the target now{{if .OldMasked}} (masked){{end}}, lines marked + {{if .Inline}}were sent by the agent (not from git){{else}}come from git, commit {{printf "%.12s" .Commit}}{{end}}; {{.Removed}} removed, {{.Added}} added</span></div>
<div class="diff-wrap"><table class="diff">
<thead><tr><th scope="col">current</th><th scope="col">new</th><th scope="col"><span class="vh">change</span></th><th scope="col">line</th></tr></thead>
{{range .Hunks}}<tbody><tr class="diff-hunk"><td colspan="4">{{.Header}}</td></tr>
{{range .Lines}}<tr class="diff-{{.Class}}"><td class="diff-num">{{.Old}}</td><td class="diff-num">{{.New}}</td><td class="diff-sign">{{.Sign}}{{if .SignName}}<span class="vh"> {{.SignName}}</span>{{end}}</td><td class="diff-text">{{range .Segs}}{{if .Masked}}<span class="diff-masked">{{.Text}}</span>{{else}}{{.Text}}{{end}}{{end}}</td></tr>
{{end}}</tbody>
{{end}}</table></div></div></details>{{end}}{{end}}{{end}}
{{- define "putchange"}}{{if .New}}{{template "badge" (badge "change" "new")}}{{else}}{{template "badge" (badge "change" "overwrite")}}{{end}}{{end}}
{{- define "fullcontent"}}{{template "longnote" .}}<div class="agent" role="group" aria-label="Full new content">
<div class="agent-label">{{icon "file-text"}}Full new content <span class="note note-wide">– {{if .Put.Inline}}sent by the agent, not from git{{else}}from git, commit {{printf "%.12s" .Put.Commit}}{{end}}; exactly what will be written ({{.Put.NewSize}})</span></div>
{{if .Long}}<div class="scrollbox" tabindex="0" role="region" aria-label="Full new content of step {{.N}}, {{.Lines}} lines, scrollable">{{end}}<pre class="code">
{{.Put.Full}}</pre>{{if .Long}}</div>{{end}}</div>{{template "wholenote" .}}{{end}}
{{- define "putfacts"}}{{$s := .}}{{with .Put}}<div class="put-facts">
<p class="sub">{{template "steplabel" $s}}: the file</p>
<div class="agent" role="group" aria-label="File named by the agent">
<div class="agent-label">{{icon "file-text"}}File <span class="note note-wide">– {{if .Inline}}named by the agent; the content was sent by the agent in the request (the gate does not know where it came from){{else}}named by the agent; the gate fetched the content itself{{end}}</span></div>
<dl class="facts quoted">{{if not .Inline}}<div class="full"><dt>Path in the repository</dt><dd class="mono">{{.Path}}</dd></div>{{end}}
<div class="full"><dt>Destination on the target</dt><dd class="mono">{{.Dest}}</dd></div></dl></div>
<dl class="facts facts-compact">
{{if .Inline}}<div><dt>Source</dt><dd>inline – sent by the agent</dd></div>{{else}}<div><dt>Source</dt><dd><span class="mono">{{.Source}}</span>{{if .SourceDescription}}<span class="desc">{{.SourceDescription}}</span>{{end}}</dd></div>
<div><dt>Repository</dt><dd class="mono">{{.Repo}}</dd></div>{{end}}
<div><dt>Change</dt><dd>{{template "putchange" .}}</dd></div>
<div><dt>Size</dt><dd>{{if .New}}{{.NewSize}}{{else}}{{.OldSize}} → {{.NewSize}}{{end}}</dd></div>
<div><dt>Mode</dt><dd><span class="mono">{{.Mode}}</span> {{if .New}}(new file){{else}}(kept){{end}}{{if .OldOwner}}; owner <span class="mono">{{.OldOwner}}</span> kept where the account can{{end}}</dd></div>
{{if not .Inline}}<div class="full"><dt>Commit</dt><dd class="mono">{{.Commit}}</dd></div>{{end}}
<div class="full"><dt>New content (sha256)</dt><dd class="mono">{{.NewSHA}}</dd></div>
{{if not .New}}<div class="full"><dt>Current file on the target (sha256)</dt><dd class="mono">{{.OldSHA}}</dd></div>{{end}}
</dl>
{{if not (or .Released .FullOpen)}}{{template "fullcontent" $s}}{{end}}</div>{{end}}{{end}}`

var detailPage = parse("detail", `{{template "start" .}}
<div class="page-head"><h1>Write request</h1>{{if .R.Running}}<p class="muted" role="status" data-live-running>running – this page updates itself</p>{{end}}</div>
{{template "detailcard" .}}
{{scripts}}{{template "end"}}`+rwCard+`{{define "detailcard"}}<div class="live-region" data-region="card">{{with .R}}{{template "rwcard" .}}{{end}}</div>{{end}}`)
