use strictures 2;
use Test2::V0;
use FindBin;
use IPC::Open3 qw(open3);
use Overnet::Program::LiveHandoff::WorkerIPC;
use Symbol qw(gensym);
use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime);

my $relative = 'deploy/podman/names-worker.pl';
my $root = "$FindBin::Bin/..";
open my $manifest, '<', "$root/MANIFEST" or die "read distribution manifest: $!";
my @paths = <$manifest>;
close $manifest or die "close manifest: $!";
ok scalar(grep { /^\Q$relative\E(?:\s|$)/mxs } @paths), 'distribution includes the reference artifact';
my $worker = "$root/$relative";
ok -s $worker && -s $worker <= 32_768, 'reference is a bounded local artifact';

my $stderr = gensym;
my ($input, $output);
my $child = open3($input, $output, $stderr, $^X, $worker, 4);
my $wire = Overnet::Program::LiveHandoff::WorkerIPC->new(
  reader => $output, writer => $input, generation => 4, dispatch_timeout_ms => 1000,
);
my @visible = ('+zoe', '@alice', 'Carol', 'bob', 'bob');
my $request = {kind => 'order-irc-names', names => \@visible};
ok $wire->ready(deadline()), 'reference speaks the shared worker startup protocol';
is $wire->dispatch($request), \@visible, 'reference preserves order, case, role prefixes and repeated entries';
is $wire->snapshot(deadline()), 'names-v1', 'reference exports the compatible stateless marker';
ok !$wire->restore($wire->state_format, 'future-format', deadline()), 'unsupported snapshot does not claim success';
ok $wire->restore($wire->state_format, 'names-v1', deadline()), 'reference accepts the supported marker';
is $wire->dispatch($request), \@visible, 'supported restore does not change normal ordering';
is $wire->dispatch({kind => 'other-projection', names => \@visible}), undef, 'reference accepts only the NAMES projection';
is $wire->dispatch({kind => 'order-irc-names', names => ['a', "b\n"]}), undef, 'invalid nick data yields the host fallback';
is $wire->dispatch($request), \@visible, 'unsupported request does not affect later ordinary requests';

close $input or die "close reference input: $!";
my $reaped = eval {
  local $SIG{ALRM} = sub { die "reference worker did not exit after end of input\n" };
  alarm 3;
  waitpid $child, 0;
};
alarm 0;
if (!defined $reaped) {
  kill 'TERM', $child;
  waitpid $child, 0;
}
is $reaped, $child, 'closing the host pipe cleanly stops the idle reference process';
is $? >> 8, 0, 'clean pipe shutdown exits successfully';
done_testing;

sub deadline { return clock_gettime(CLOCK_MONOTONIC) + 1 }
