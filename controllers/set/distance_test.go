package set

import (
	"math/rand/v2"
	"slices"
	"testing"

	v2 "github.com/metal-stack/firewall-controller-manager/api/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testFirewall(spec, actual v2.FirewallDistance, isConnected bool) *v2.Firewall {
	status := v2.ConditionFalse
	if isConnected {
		status = v2.ConditionTrue
	}

	return &v2.Firewall{
		Distance: spec,
		Status: v2.FirewallStatus{
			ControllerStatus: &v2.ControllerConnection{ActualDistance: actual},
			Conditions:       v2.Conditions{v2.NewCondition(v2.FirewallControllerConnected, status, "", "")},
		},
	}
}

func Test_blocksStandby(t *testing.T) {
	unsupported := testFirewall(0, 0, true)
	unsupported.Status.Conditions.Set(v2.NewCondition(v2.FirewallDistanceConfigured, v2.ConditionTrue, v2.DistanceNotCheckingReason, ""))

	for name, tt := range map[string]struct {
		fws  []*v2.Firewall
		want bool
	}{
		"no firewall":                {want: false},
		"just created":               {fws: []*v2.Firewall{{}}, want: false},
		"distance supported":         {fws: []*v2.Firewall{testFirewall(0, 0, true)}, want: false},
		"distance not supported":     {fws: []*v2.Firewall{unsupported}, want: true},
		"one of them not supporting": {fws: []*v2.Firewall{testFirewall(0, 0, true), unsupported}, want: true},
	} {
		if got := blocksStandby(tt.fws); got != tt.want {
			t.Errorf("%s: blocksStandby() = %v, want %v", name, got, tt.want)
		}
	}
}

func Test_nextDistances(t *testing.T) {
	unsupported := testFirewall(0, 0, true)
	unsupported.Status.Conditions.Set(v2.NewCondition(v2.FirewallDistanceConfigured, v2.ConditionTrue, v2.DistanceNotCheckingReason, ""))

	tests := []struct {
		name string
		base v2.FirewallDistance
		fws  []*v2.Firewall
		want []v2.FirewallDistance
	}{
		{
			name: "single firewall",
			fws:  []*v2.Firewall{testFirewall(3, 3, true)},
			want: []v2.FirewallDistance{0},
		},
		{
			name: "stable replicas",
			fws:  []*v2.Firewall{testFirewall(0, 0, true), testFirewall(1, 1, true), testFirewall(2, 2, true), testFirewall(2, 2, true)},
			want: []v2.FirewallDistance{0, 1, 2, 2},
		},
		{
			name: "active lost the connection but may still forward traffic, standby must not get the same distance",
			fws:  []*v2.Firewall{testFirewall(1, 1, true), testFirewall(0, 0, false)},
			want: []v2.FirewallDistance{1, 8},
		},
		{
			name: "former active has not confirmed yet",
			fws:  []*v2.Firewall{testFirewall(1, 1, true), testFirewall(8, 0, true)},
			want: []v2.FirewallDistance{1, 8},
		},
		{
			name: "former active has confirmed",
			fws:  []*v2.Firewall{testFirewall(1, 1, true), testFirewall(8, 8, true)},
			want: []v2.FirewallDistance{0, 8},
		},
		{
			name: "new active has confirmed",
			fws:  []*v2.Firewall{testFirewall(0, 0, true), testFirewall(8, 8, true)},
			want: []v2.FirewallDistance{0, 1},
		},
		{
			name: "active was deleted",
			fws:  []*v2.Firewall{testFirewall(1, 1, true), testFirewall(2, 2, true)},
			want: []v2.FirewallDistance{0, 2},
		},
		{
			name: "standby moves back first",
			base: v2.FirewallLongestDistance,
			fws:  []*v2.Firewall{testFirewall(0, 0, true), testFirewall(1, 1, true)},
			want: []v2.FirewallDistance{0, 8},
		},
		{
			name: "active moves back after the standby",
			base: v2.FirewallLongestDistance,
			fws:  []*v2.Firewall{testFirewall(0, 0, true), testFirewall(8, 8, true)},
			want: []v2.FirewallDistance{8, 8},
		},
		{
			name: "disconnected standby does not block",
			base: v2.FirewallLongestDistance,
			fws:  []*v2.Firewall{testFirewall(0, 0, true), testFirewall(1, 1, false)},
			want: []v2.FirewallDistance{8, 8},
		},
		{
			name: "firewall-controllers without support for distances do not block",
			fws:  []*v2.Firewall{testFirewall(3, 3, true), unsupported},
			want: []v2.FirewallDistance{0, 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, nextDistances(tt.fws, tt.base))
		})
	}
}

// Test_nextDistances_convergence applies the distances in random order and verifies that there
// are never two firewalls which compete for the traffic. For active/passive pairs, it must move at most once.
func Test_nextDistances_convergence(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec

	for range 5000 {
		var (
			n        = 2 + rng.IntN(3)
			from, to = v2.FirewallDistance(0), v2.FirewallDistance(0)
			fws      []*v2.Firewall
		)

		switch rng.IntN(3) {
		case 0:
			to = v2.FirewallLongestDistance
		case 1:
			from = v2.FirewallRollingUpdateSetDistance
		}

		for i := range n {
			d := targetDistance(from, i)
			fws = append(fws, testFirewall(d, d, true))
		}

		if from == to {
			// the order of importance has changed
			rng.Shuffle(n, func(i, j int) { fws[i], fws[j] = fws[j], fws[i] })
		}

		var (
			active = leader(t, fws)
			moves  = 0
		)

		for step := 0; ; step++ {
			require.Less(t, step, 1000, "distances do not converge")

			next := nextDistances(fws, to)
			for i, fw := range fws {
				fw.Distance = next[i]
			}

			if slices.Equal(next, nextDistances(fws, to)) && !slices.ContainsFunc(fws, func(fw *v2.Firewall) bool {
				return fw.Distance != fw.Status.ControllerStatus.ActualDistance
			}) {
				break
			}

			pending := slices.DeleteFunc(slices.Clone(fws), func(fw *v2.Firewall) bool {
				return fw.Distance == fw.Status.ControllerStatus.ActualDistance
			})
			if len(pending) == 0 {
				continue
			}

			// one of the firewalls configures its distance
			fw := pending[rng.IntN(len(pending))]
			fw.Status.ControllerStatus.ActualDistance = fw.Distance

			if to == v2.FirewallLongestDistance && fws[0].Status.ControllerStatus.ActualDistance == to {
				// the other set has taken over
				continue
			}

			if l := leader(t, fws); l != active {
				active = l
				moves++
			}
		}

		for i, fw := range fws {
			assert.Equal(t, targetDistance(to, i), fw.Distance)
		}
		if n == 2 {
			require.LessOrEqual(t, moves, 1)
		}
		require.LessOrEqual(t, moves, 2)
	}
}

func leader(t *testing.T, fws []*v2.Firewall) *v2.Firewall {
	distance := func(fw *v2.Firewall) v2.FirewallDistance { return fw.Status.ControllerStatus.ActualDistance }

	sorted := slices.SortedFunc(slices.Values(fws), func(a, b *v2.Firewall) int { return int(distance(a)) - int(distance(b)) })
	require.Less(t, distance(sorted[0]), distance(sorted[1]), "two firewalls compete for the traffic")

	return sorted[0]
}
