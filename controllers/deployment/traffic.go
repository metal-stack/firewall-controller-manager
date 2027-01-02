package deployment

import (
	"fmt"
	"slices"
	"time"

	v2 "github.com/metal-stack/firewall-controller-manager/api/v2"
	"github.com/metal-stack/firewall-controller-manager/controllers"
	"github.com/metal-stack/metal-lib/pkg/pointer"
)

const (
	// distanceConfirmationTimeout defines how long a rolling update waits for a connected firewall to configure its distance.
	distanceConfirmationTimeout = 5 * time.Minute
	distanceConfirmationRetry   = 5 * time.Second
)

// moveTraffic moves the traffic from the old sets to the latest one before the old ones are deleted:
//
//  1. The old sets get the longest distance, such that the latest set takes over.
//  2. The latest set gets the shortest distance.
//
// Every step waits until the firewalls have confirmed their distance. Until then, a requeue error is returned.
// If an old firewall does not release the traffic, the second step is left to the reconciliation after its deletion.
func (c *controller) moveTraffic(r *controllers.Ctx[*v2.FirewallDeployment], oldSets []*v2.FirewallSet, latestSet *v2.FirewallSet) error {
	oldSets = slices.DeleteFunc(slices.Clone(oldSets), func(set *v2.FirewallSet) bool {
		return set.DeletionTimestamp != nil
	})

	if len(oldSets) == 0 || latestSet.Spec.Replicas == 0 {
		return nil
	}

	var oldFirewalls []*v2.Firewall

	for _, set := range oldSets {
		if err := c.setDistance(r, set, v2.FirewallLongestDistance); err != nil {
			return err
		}

		fws, err := c.firewallsOf(r, set)
		if err != nil {
			return err
		}

		oldFirewalls = append(oldFirewalls, fws...)
	}

	for _, fw := range oldFirewalls {
		if !hasDistance(fw, v2.FirewallLongestDistance) && !cannotConfirmDistance(fw) {
			return controllers.RequeueAfter(distanceConfirmationRetry, fmt.Sprintf("waiting for old firewall %q to release the traffic", fw.Name))
		}
	}

	if slices.ContainsFunc(oldFirewalls, func(fw *v2.Firewall) bool { return !hasDistance(fw, v2.FirewallLongestDistance) }) {
		// The firewall may still attract traffic with the shortest distance, so the latest set can only get it after the
		// deletion. This is always the case for firewalls that do not support distances. The latest set takes over with its
		// longer distance as soon as the old firewalls are gone.
		r.Log.Info("not all old firewalls have confirmed their distance, deleting them before the latest set gets the shortest distance")
		return nil
	}

	if err := c.setDistance(r, latestSet, v2.FirewallShortestDistance); err != nil {
		return err
	}

	latestFirewalls, err := c.firewallsOf(r, latestSet)
	if err != nil {
		return err
	}

	if slices.ContainsFunc(latestFirewalls, func(fw *v2.Firewall) bool { return hasDistance(fw, v2.FirewallShortestDistance) }) {
		return nil
	}

	if !slices.ContainsFunc(latestFirewalls, func(fw *v2.Firewall) bool { return !cannotConfirmDistance(fw) }) {
		return nil
	}

	return controllers.RequeueAfter(distanceConfirmationRetry, "waiting for the latest firewall set to take over the traffic")
}

func (c *controller) setDistance(r *controllers.Ctx[*v2.FirewallDeployment], set *v2.FirewallSet, distance v2.FirewallDistance) error {
	if set.Spec.Distance == distance {
		return nil
	}

	set.Spec.Distance = distance

	if err := c.c.GetSeedClient().Update(r.Ctx, set); err != nil {
		return fmt.Errorf("unable to set distance of set %q to %d: %w", set.Name, distance, err)
	}

	r.Log.Info("changed distance of firewall set", "set-name", set.Name, "distance", distance)

	return nil
}

func (c *controller) firewallsOf(r *controllers.Ctx[*v2.FirewallDeployment], set *v2.FirewallSet) ([]*v2.Firewall, error) {
	fws, _, err := controllers.GetOwnedResources(r.Ctx, c.c.GetSeedClient(), nil, set, &v2.FirewallList{}, func(fl *v2.FirewallList) []*v2.Firewall {
		return fl.GetItems()
	})
	if err != nil {
		return nil, fmt.Errorf("unable to get owned firewalls: %w", err)
	}

	return fws, nil
}

func hasDistance(fw *v2.Firewall, distance v2.FirewallDistance) bool {
	return fw.Distance == distance && fw.Status.ControllerStatus != nil && fw.Status.ControllerStatus.ActualDistance == distance
}

// cannotConfirmDistance returns true if there is no sense in waiting for the firewall to confirm its distance.
func cannotConfirmDistance(fw *v2.Firewall) bool {
	if v2.IsDistanceUnsupported(fw) {
		return true
	}

	if pointer.SafeDeref(fw.Status.Conditions.Get(v2.FirewallControllerConnected)).Status != v2.ConditionTrue {
		return true
	}

	cond := pointer.SafeDeref(fw.Status.Conditions.Get(v2.FirewallDistanceConfigured))

	return cond.Status == v2.ConditionFalse && time.Since(cond.LastTransitionTime.Time) > distanceConfirmationTimeout
}
