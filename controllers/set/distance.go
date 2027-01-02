package set

import (
	"slices"

	v2 "github.com/metal-stack/firewall-controller-manager/api/v2"
	"github.com/metal-stack/metal-lib/pkg/pointer"
)

// targetDistance returns the distance that a firewall should finally have.
//
// We stagger the firewall replicas to achieve active/standby behavior:
//
//   - The most important firewall gets the shortest distance within a set and attracts the traffic.
//   - The second most important firewall gets a longer distance, such that it takes over in case the first one dies.
//   - The rest of the firewalls get an even longer distance. One of them moves up on the next set sync after deletion
//     of the "active" replica.
func targetDistance(base v2.FirewallDistance, rank int) v2.FirewallDistance {
	return min(base+v2.FirewallDistance(min(rank, 2)), v2.FirewallLongestDistance) // nolint:gosec
}

// nextDistances returns the distances that can be assigned to the given firewalls now, on the way to their target distance.
// The firewalls must be sorted by importance.
//
// A distance only becomes effective when the firewall-controller has applied it, and a firewall that lost its connection to
// the API may still forward traffic with its old distance. So, two firewalls must never compete for the shortest distance and
// the traffic must move at most once. For this:
//
//   - A firewall only gets a distance if no other firewall has or may still have the same one. If a more important firewall
//     blocks the distance of a less important one, the latter gets out of the way with the longest distance.
//   - Firewalls move up in the order of their importance and move back in the reverse order.
//
// The function needs to be called again after a firewall has confirmed its distance.
func nextDistances(fws []*v2.Firewall, base v2.FirewallDistance) []v2.FirewallDistance {
	result := make([]v2.FirewallDistance, len(fws))

	for i, fw := range fws {
		var (
			current = fw.Distance
			target  = targetDistance(base, i)
		)

		switch {
		case target == current || !distanceSupported(fw):
			result[i] = target
		case target < current:
			result[i] = current
			if mayMoveUp(fws, i, target) {
				result[i] = target
			}
		default:
			result[i] = moveBack(fws, i, base, target)
		}
	}

	return result
}

func mayMoveUp(fws []*v2.Firewall, rank int, target v2.FirewallDistance) bool {
	for i, other := range fws {
		if i == rank || !distanceSupported(other) {
			continue
		}

		shortest, longest := possibleDistances(other)

		if i < rank {
			// a disconnected firewall does not confirm anything, but it must not block the others either
			// the firewalls from the third one on share the same distance, so they do not wait for each other
			if connected(other) && longest >= target && i < 2 {
				return false
			}
			continue
		}

		if rank < 2 && shortest <= target {
			return false
		}
	}

	return true
}

func moveBack(fws []*v2.Firewall, rank int, base, target v2.FirewallDistance) v2.FirewallDistance {
	var blocked, wait bool

	for i, other := range fws {
		if i == rank || !distanceSupported(other) {
			continue
		}

		shortest, longest := possibleDistances(other)

		// the firewalls from the third one on share the same distance
		if (i < rank || rank < 2) && shortest <= target && target <= longest {
			blocked = true
		}

		if i > rank && connected(other) && shortest < target {
			wait = true
		}
	}

	switch {
	case blocked && target < v2.FirewallLongestDistance:
		if hasUniqueSuccessor(fws, rank) || hasConfirmed(fws[0], base) {
			return v2.FirewallLongestDistance
		}
		// otherwise the traffic could end up at multiple firewalls that share the same distance
		return fws[rank].Distance
	case wait:
		return fws[rank].Distance
	default:
		return target
	}
}

// possibleDistances returns the range of distances a firewall may currently announce.
func possibleDistances(fw *v2.Firewall) (shortest, longest v2.FirewallDistance) {
	// firewalls start with the longest distance until the firewall-controller has connected
	actual := v2.FirewallLongestDistance
	if fw.Status.ControllerStatus != nil {
		actual = fw.Status.ControllerStatus.ActualDistance
	}

	return min(fw.Distance, actual), max(fw.Distance, actual)
}

// hasUniqueSuccessor returns true if the given firewall attracts the traffic and exactly one other attracts it afterwards.
func hasUniqueSuccessor(fws []*v2.Firewall, rank int) bool {
	var (
		next  = v2.FirewallLongestDistance
		count = 0
	)

	for i, other := range fws {
		if i == rank {
			continue
		}

		switch shortest, _ := possibleDistances(other); {
		case shortest < next:
			next, count = shortest, 1
		case shortest == next:
			count++
		}
	}

	_, longest := possibleDistances(fws[rank])

	return longest < next && count == 1
}

func hasConfirmed(fw *v2.Firewall, distance v2.FirewallDistance) bool {
	shortest, longest := possibleDistances(fw)
	return shortest == distance && longest == distance
}

func connected(fw *v2.Firewall) bool {
	return pointer.SafeDeref(fw.Status.Conditions.Get(v2.FirewallControllerConnected)).Status == v2.ConditionTrue
}

// blocksStandby returns true if another firewall must not be added because an existing one is known to ignore its distance.
// Firewalls that have not reported anything yet do not block, such that all firewalls of a new set are created at once.
func blocksStandby(fws []*v2.Firewall) bool {
	return slices.ContainsFunc(fws, func(fw *v2.Firewall) bool { return !distanceSupported(fw) })
}

// distanceSupported returns false if the firewall-controller does not support distances or if there is none.
// The distance has no effect on these firewalls, so there is no sense in waiting for them.
func distanceSupported(fw *v2.Firewall) bool {
	return !v2.IsDistanceUnsupported(fw)
}
