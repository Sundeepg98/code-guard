#!/usr/bin/perl
# code-guard launcher. Claude Code runs this for every hook event listed in settings.snippet.json.
# It decides scope with no modules beyond core Perl, then loads code-guard-main.pl from the same folder.
#  - Outside the root folder (hook input "cwd" and $CLAUDE_PROJECT_DIR both outside): exit 0, nothing else runs.
#  - Inside: run the main logic. If the main file is missing or fails to compile, a PreToolUse call is
#    DENIED (fail closed); Stop/SubagentStop/UserPromptSubmit/PostToolUse let the action through and log.
#  - It never exits 2, which Stop would treat as "keep working": the END block turns a 2 into a 1.
# Usage: code-guard.pl <pre|post|postfail|prompt|stop|substop|classify|replay> [--root DIR] [--state DIR] [...]
BEGIN {   # a hook inherits the user's environment: PERL5LIB and PERLLIB can put other builds of core modules first, and PERL5OPT (-C), PERL_UNICODE and PERLIO change how the input is read. Run again without them, before any module loads
  my @v = grep { defined $ENV{$_} } qw(PERL5LIB PERLLIB PERL5OPT PERL_UNICODE PERLIO);
  if (@v) { delete @ENV{@v}; exec { $^X } $^X, $0, @ARGV; binmode STDIN; binmode STDOUT; binmode STDERR }   # only if the exec fails: at least read and write bytes
}
use strict; use warnings;
END { $? = 1 if $? == 2 }
my $mode = shift @ARGV // '';
my %opt = (root => ($ENV{HOME} // '') . '/Code', state => ($ENV{HOME} // '') . '/.claude/code-guard/state');
while (@ARGV) { my $k = shift @ARGV; if ($k =~ /^--([\w-]+)$/) { (my $n = $1) =~ tr/-/_/; $opt{$n} = shift @ARGV; } else { push @{$opt{'?'}}, $k } }   # a word that is no --name (--name=value, a stray word) is kept for the main file to report
my $batch = ($mode eq 'classify' || $mode eq 'replay');
my $raw = $batch ? '' : do { local $/; <STDIN> } // '';
sub under { my ($p, $r) = @_; return 0 unless defined $p && length $p && length $r; $p =~ s{/+$}{}; $r =~ s{/+$}{}; return ($p eq $r || index($p, "$r/") == 0) ? 1 : 0; }
unless ($batch) {
  my $i = index($raw, '"tool_input"'); my $top = $i >= 0 ? substr($raw, 0, $i) : $raw;   # the top-level "cwd" comes before tool_input; a "cwd" inside tool_input is not read
  my ($cwd) = $top =~ /"cwd"\s*:\s*"((?:[^"\\]|\\.)*)"/;
  if (defined $cwd) { $cwd =~ s/\\(["\\\/])/$1/g; }
  elsif (index($raw, '"cwd"') >= 0) { require JSON::PP; my $j = eval { JSON::PP->new->utf8->decode($raw) }; $cwd = $j->{cwd} if ref $j eq 'HASH' && defined $j->{cwd} && !ref $j->{cwd}; }   # cwd after tool_input: decode (E2)
  exit 0 unless under($cwd, $opt{root}) || under($ENV{CLAUDE_PROJECT_DIR}, $opt{root});
}
if ($mode eq 'post' || $mode eq 'postfail') {   # fast path: only calls that pre recorded, and Workflow launches, need work
  my $i = rindex($raw, '"tool_use_id"'); my $tuid = ($i >= 0 && substr($raw, $i, 300) =~ /^"tool_use_id"\s*:\s*"([^"]+)"/) ? $1 : '';
  (my $safe = $tuid) =~ s/[^\w.-]/_/g; $safe = substr($safe, 0, 120);
  exit 0 unless (length $safe && -e "$opt{state}/pending/$safe") || $raw =~ /"tool_name"\s*:\s*"Workflow"/;
}
sub jstr { my $s = shift; $s =~ s/(["\\])/\\$1/g; $s =~ s/\n/\\n/g; $s =~ s/([\x00-\x1f])/sprintf('\\u%04x', ord $1)/ge; return "\"$s\""; }
my $dir = $0 =~ m{/} ? ($0 =~ s{/[^/]*$}{}r) : '.';
$opt{guard_dir} //= $dir;
my $main = "$dir/code-guard-main.pl";
my $ok = eval { my $r = do $main; die($@ || "cannot load $main: $!\n") unless defined $r; CodeGuard::run($mode, $raw, \%opt); 1; };
exit 0 if $ok;
my $err = $@ // 'unknown error'; $err =~ s/\s+$//; $err = substr($err, 0, 2000);
$err = eval { CodeGuard::redact($err) } // '(error text withheld)' if defined &CodeGuard::redact;
$err = substr($err, 0, 400);
eval { my $ld = "$opt{state}/log"; mkdir $opt{state}; mkdir $ld; open my $fh, '>>', "$ld/errors.log" or die; print $fh scalar(gmtime) . " mode=$mode error=$err\n"; close $fh; };
if ($mode eq 'pre') {
  my $ev = $raw =~ /"hook_event_name"\s*:\s*"PreSkillShellCommand"/ ? 'PreSkillShellCommand' : 'PreToolUse';
  my $why = jstr("code-guard: internal error, so this call is blocked (fail closed): $err. The guard files are in $dir; see INSTALL.md there to fix or uninstall.");
  print '{"hookSpecificOutput":{"hookEventName":"' . $ev . '","permissionDecision":"deny","permissionDecisionReason":' . $why . '}'
    . ($ev eq 'PreSkillShellCommand' ? ',"decision":"block","reason":' . $why : '') . '}';
}
exit 0;
