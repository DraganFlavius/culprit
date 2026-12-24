#!/usr/bin/perl
# Makes every compressed section of a program claim to unpack to 32 terabytes.
use strict;
use warnings;
my ($path) = @ARGV;
open(my $f, '+<:raw', $path) or die "$path: $!";
my $at = sub { my ($o, $n) = @_; seek($f, $o, 0); read($f, my $b, $n) == $n or die; $b };
my $sections = unpack('Q<', $at->(40, 8));
my $done = 0;
for my $i (0 .. unpack('S<', $at->(60, 2)) - 1) {
    my ($flags, undef, $offset) = unpack('Q<3', $at->($sections + $i * 64 + 8, 24));
    next unless $flags & 0x800;
    seek($f, $offset + 8, 0);
    print $f pack('Q<', 1 << 45);
    $done++;
}
close($f) or die $!;
die "no compressed section\n" unless $done;
