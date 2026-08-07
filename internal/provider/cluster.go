package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bhuvan-somisetty/kmra/internal/domain"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

// ClusterProvider queries live Kubernetes cluster API endpoints using client-go.
type ClusterProvider struct{}

// NewClusterProvider creates a new ClusterProvider instance.
func NewClusterProvider() *ClusterProvider {
	return &ClusterProvider{}
}

// FetchClusterResources connects to K8s API server and retrieves active workload resources.
func (cp *ClusterProvider) FetchClusterResources(ctx context.Context, kubeconfigPath, contextName, namespace string) ([]domain.Resource, error) {
	if kubeconfigPath == "" {
		if home := os.Getenv("HOME"); home != "" {
			kubeconfigPath = filepath.Join(home, ".kube", "config")
		} else if userHome := os.Getenv("USERPROFILE"); userHome != "" {
			kubeconfigPath = filepath.Join(userHome, ".kube", "config")
		}
	}

	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfigPath != "" {
		loadingRules.ExplicitPath = kubeconfigPath
	}

	configOverrides := &clientcmd.ConfigOverrides{}
	if contextName != "" {
		configOverrides.CurrentContext = contextName
	}

	clientConfig := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, configOverrides)
	restConfig, err := clientConfig.ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to build kubeconfig from '%s': %w", kubeconfigPath, err)
	}

	clientset, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize kubernetes client: %w", err)
	}

	var resources []domain.Resource

	// 1. Fetch Deployments
	deployments, err := clientset.AppsV1().Deployments(namespace).List(ctx, metav1.ListOptions{})
	if err == nil {
		for _, d := range deployments.Items {
			res := domain.Resource{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Name:       d.Name,
				Namespace:  d.Namespace,
				FilePath:   fmt.Sprintf("cluster://%s/deployments/%s", d.Namespace, d.Name),
				PodSpec:    convertPodSpec(d.Spec.Template.Spec),
			}
			resources = append(resources, res)
		}
	}

	// 2. Fetch StatefulSets
	statefulSets, err := clientset.AppsV1().StatefulSets(namespace).List(ctx, metav1.ListOptions{})
	if err == nil {
		for _, sts := range statefulSets.Items {
			res := domain.Resource{
				APIVersion: "apps/v1",
				Kind:       "StatefulSet",
				Name:       sts.Name,
				Namespace:  sts.Namespace,
				FilePath:   fmt.Sprintf("cluster://%s/statefulsets/%s", sts.Namespace, sts.Name),
				PodSpec:    convertPodSpec(sts.Spec.Template.Spec),
			}
			resources = append(resources, res)
		}
	}

	// 3. Fetch DaemonSets
	daemonSets, err := clientset.AppsV1().DaemonSets(namespace).List(ctx, metav1.ListOptions{})
	if err == nil {
		for _, ds := range daemonSets.Items {
			res := domain.Resource{
				APIVersion: "apps/v1",
				Kind:       "DaemonSet",
				Name:       ds.Name,
				Namespace:  ds.Namespace,
				FilePath:   fmt.Sprintf("cluster://%s/daemonsets/%s", ds.Namespace, ds.Name),
				PodSpec:    convertPodSpec(ds.Spec.Template.Spec),
			}
			resources = append(resources, res)
		}
	}

	// 4. Fetch Pods
	pods, err := clientset.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{})
	if err == nil {
		for _, p := range pods.Items {
			if len(p.OwnerReferences) > 0 {
				continue
			}
			res := domain.Resource{
				APIVersion: "v1",
				Kind:       "Pod",
				Name:       p.Name,
				Namespace:  p.Namespace,
				FilePath:   fmt.Sprintf("cluster://%s/pods/%s", p.Namespace, p.Name),
				PodSpec:    convertPodSpec(p.Spec),
			}
			resources = append(resources, res)
		}
	}

	return resources, nil
}

func convertPodSpec(spec interface{}) map[string]interface{} {
	result := make(map[string]interface{})
	data, err := json.Marshal(spec)
	if err != nil {
		return result
	}
	_ = json.Unmarshal(data, &result)
	return result
}
