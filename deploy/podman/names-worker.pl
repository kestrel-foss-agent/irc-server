#!/usr/bin/env perl
# Trusted, local reference worker for the optional IRC NAMES projection.
use strictures 2;
use English qw(-no_match_vars);
use Errno qw(EINTR);
use IO::Select;
use Overnet::Program::LiveHandoff::WorkerIPC;
use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime);

my ($generation) = @ARGV;
my $wire = Overnet::Program::LiveHandoff::WorkerIPC->new(
  reader => \*STDIN, writer => \*STDOUT, generation => $generation,
);
my $readable = IO::Select->new(\*STDIN);
my $state = 'names-v1';

while (1) {
  # Idle connections need not send a heartbeat. Bound framing only once
  # input (including EOF) arrives; never retry an incomplete request.
  local $OS_ERROR = 0;
  if (!$readable->can_read) {
    next if $OS_ERROR == EINTR;
    last;
  }
  my $deadline = clock_gettime(CLOCK_MONOTONIC) + 0.25;
  my $request = eval { $wire->_receive($deadline) } or last;
  last if $request->{generation} ne $generation;
  my ($operation, $body) = @{$request}{qw(operation body)};
  my $reply;
  if ($operation eq 'ready') {
    $reply = 'ready';
  } elsif ($operation eq 'snapshot') {
    $reply = $state;
  } elsif ($operation eq 'restore') {
    $reply = defined $body && !ref $body && $body eq $state ? 'stored' : 'unsupported';
  } elsif ($operation eq 'dispatch') {
    $reply = preserve_order($body);
  }
  my $sent = eval { $wire->_send({%{$request}, body => $reply}, $deadline); 1 };
  last if !$sent;
}

sub preserve_order {
  my ($projection) = @_;
  return if ref $projection ne 'HASH' || keys %{$projection} != 2
    || ($projection->{kind} // q{}) ne 'order-irc-names'
    || ref $projection->{names} ne 'ARRAY';
  my @visible = @{$projection->{names}};
  return if @visible < 2 || @visible > 128;
  return if grep { !defined $_ || ref $_ || !/\A[\x21-\x7e]{1,80}\z/mxs } @visible;
  # Do not sort or remove anything. The stable IRC service already orders
  # this list and attaches privilege markers before asking for a projection.
  return \@visible;
}
