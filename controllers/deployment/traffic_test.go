package deployment

import (
	"testing"

	"github.com/go-logr/logr/testr"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	v2 "github.com/metal-stack/firewall-controller-manager/api/v2"
	"github.com/metal-stack/firewall-controller-manager/api/v2/config"
	"github.com/metal-stack/firewall-controller-manager/controllers"
)

func Test_controller_moveTraffic(t *testing.T) {
	const namespace = "test"

	tests := []struct {
		name string
		// reason of the distance condition of the old firewall, which already has the longest distance in its spec
		reason string
		actual v2.FirewallDistance
		// wantWait is true if the old set must not be deleted yet
		wantWait     bool
		wantDistance v2.FirewallDistance
	}{
		{
			name:         "old firewall does not support distances, the new one must not compete with it",
			reason:       v2.DistanceNotCheckingReason,
			wantDistance: v2.FirewallRollingUpdateSetDistance,
		},
		{
			name:         "old firewall has not released the traffic yet",
			reason:       "NotConfigured",
			wantWait:     true,
			wantDistance: v2.FirewallRollingUpdateSetDistance,
		},
		{
			name:         "old firewall has released the traffic, wait until the new one attracts it",
			reason:       "Configured",
			actual:       v2.FirewallLongestDistance,
			wantWait:     true,
			wantDistance: v2.FirewallShortestDistance,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			require.NoError(t, v2.AddToScheme(scheme))

			newSet := func(name string, distance v2.FirewallDistance) *v2.FirewallSet {
				return &v2.FirewallSet{
					Name: name, Namespace: namespace, UID: types.UID(name),
					Spec: v2.FirewallSetSpec{Replicas: 1, Distance: distance},
				}
			}
			newFirewall := func(set *v2.FirewallSet, reason string, actual v2.FirewallDistance) *v2.Firewall {
				return &v2.Firewall{
					Name: set.Name, Namespace: namespace,
					OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(set, v2.GroupVersion.WithKind("FirewallSet"))},
					Distance:        set.Spec.Distance,
					Status: v2.FirewallStatus{
						ControllerStatus: &v2.ControllerConnection{ActualDistance: actual},
						Conditions: v2.Conditions{
							v2.NewCondition(v2.FirewallControllerConnected, v2.ConditionTrue, "", ""),
							v2.NewCondition(v2.FirewallDistanceConfigured, v2.ConditionFalse, reason, ""),
						},
					},
				}
			}

			var (
				oldSet    = newSet("old", v2.FirewallLongestDistance)
				latestSet = newSet("latest", v2.FirewallRollingUpdateSetDistance)
				c         = fake.NewClientBuilder().WithScheme(scheme).WithObjects(
					oldSet, latestSet,
					newFirewall(oldSet, tt.reason, tt.actual),
					newFirewall(latestSet, "Configured", v2.FirewallRollingUpdateSetDistance),
				).Build()
			)

			cc, err := config.New(&config.NewControllerConfig{SeedClient: c, SeedNamespace: namespace, SkipValidation: true})
			require.NoError(t, err)

			require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(oldSet), oldSet))
			require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(latestSet), latestSet))

			err = (&controller{c: cc}).moveTraffic(&controllers.Ctx[*v2.FirewallDeployment]{
				Ctx: t.Context(),
				Log: testr.New(t),
			}, []*v2.FirewallSet{oldSet}, latestSet)
			require.Equal(t, tt.wantWait, err != nil)

			require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(latestSet), latestSet))
			require.Equal(t, tt.wantDistance, latestSet.Spec.Distance)
		})
	}
}
