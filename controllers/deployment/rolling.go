package deployment

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	v2 "github.com/metal-stack/firewall-controller-manager/api/v2"
	"github.com/metal-stack/firewall-controller-manager/controllers"
	corev1 "k8s.io/api/core/v1"
)

// rollingUpdateStrategy first creates a new set. When it becomes ready, the traffic is moved in the following order:
//
//  1. The old sets get the longest distance, such that the new set takes over.
//  2. The new set gets the shortest distance.
//  3. The old sets are deleted.
//
// Every step waits until the firewalls have confirmed their distance.
func (c *controller) rollingUpdateStrategy(r *controllers.Ctx[*v2.FirewallDeployment], ownedSets []*v2.FirewallSet, latestSet *v2.FirewallSet) error {
	if c.isNewSetRequired(r, latestSet) {
		r.Log.Info("significant changes detected in the spec, creating new firewall set", "distance", v2.FirewallRollingUpdateSetDistance)

		newSet, err := c.createNextFirewallSet(r, latestSet, &setOverrides{
			distance: v2.FirewallRollingUpdateSetDistance.Pointer(),
		})
		if err != nil {
			return err
		}

		c.recorder.Eventf(newSet, nil, corev1.EventTypeNormal, "Create", "creating set", "created firewall set %s", newSet.Name)

		ownedSets = append(ownedSets, newSet)

		return c.cleanupIntermediateSets(r, ownedSets)
	}

	err := c.syncFirewallSet(r, latestSet)
	if err != nil {
		return fmt.Errorf("unable to update firewall set: %w", err)
	}

	if latestSet.Status.ReadyReplicas != latestSet.Spec.Replicas {
		r.Log.Info("set replicas are not yet ready")

		if time.Since(latestSet.CreationTimestamp.Time) > c.c.GetProgressDeadline() {
			cond := v2.NewCondition(v2.FirewallDeploymentProgressing, v2.ConditionFalse, "ProgressDeadlineExceeded", fmt.Sprintf("FirewallSet %q has timed out progressing.", latestSet.Name))
			r.Target.Status.Conditions.Set(cond)
		}

		return c.cleanupIntermediateSets(r, ownedSets)
	}

	cond := v2.NewCondition(v2.FirewallDeploymentProgressing, v2.ConditionTrue, "NewFirewallSetAvailable", fmt.Sprintf("FirewallSet %q has successfully progressed.", latestSet.Name))
	r.Target.Status.Conditions.Set(cond)

	r.Log.Info("ensuring old sets are cleaned up")

	oldSets := controllers.Except(ownedSets, latestSet)

	err = c.moveTraffic(r, oldSets, latestSet)
	if err != nil {
		return err
	}

	return c.deleteFirewallSets(r, oldSets...)
}

func (c *controller) cleanupIntermediateSets(r *controllers.Ctx[*v2.FirewallDeployment], sets []*v2.FirewallSet) error {
	// the idea is to keep the set that carries the traffic and the latest set such that unfinished updates "in the middle" are cleaned up
	// usually, the oldest set carries the traffic unless the previous update has already moved it
	// prevents e.g. more than one firewall getting provisioned when triggering multiple spec changes quickly

	latestSet, err := controllers.MaxRevisionOf(sets)
	if err != nil {
		return err
	}

	activeSet, err := activeSetOf(controllers.Except(sets, latestSet))
	if err != nil {
		return err
	}

	intermediateSets := controllers.Except(sets, activeSet, latestSet)

	if len(intermediateSets) > 0 {
		r.Log.Info("cleaning up intermediate sets")

		err = c.deleteFirewallSets(r, intermediateSets...)
		if err != nil {
			return err
		}
	}

	return nil
}

// activeSetOf returns the set with the shortest distance. If there are multiple ones, it returns the oldest of them.
func activeSetOf(sets []*v2.FirewallSet) (*v2.FirewallSet, error) {
	if len(sets) == 0 {
		return nil, nil
	}

	shortest := slices.MinFunc(sets, func(a, b *v2.FirewallSet) int {
		return cmp.Compare(a.Spec.Distance, b.Spec.Distance)
	}).Spec.Distance

	return controllers.MinRevisionOf(slices.DeleteFunc(slices.Clone(sets), func(set *v2.FirewallSet) bool {
		return set.Spec.Distance != shortest
	}))
}
