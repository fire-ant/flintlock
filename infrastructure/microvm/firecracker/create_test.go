package firecracker

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	g "github.com/onsi/gomega"
	"github.com/spf13/afero"

	"github.com/liquidmetal-dev/flintlock/core/models"
	"github.com/liquidmetal-dev/flintlock/infrastructure/microvm/shared"
)

func TestCommand_RunsInStateDirectory(t *testing.T) {
	g.RegisterTestingT(t)

	vmid, err := models.NewVMID("test", "ns", "344780b0-6249-11ec-90d6-0242ac120003")
	g.Expect(err).NotTo(g.HaveOccurred())

	p := &fcProvider{config: &Config{FirecrackerBin: "/usr/bin/firecracker"}, fs: afero.NewMemMapFs()}
	vmState := NewState(*vmid, "/var/lib/flintlock/vm", "/run/flintlock", p.fs)

	cmd := p.command(&models.MicroVM{ID: *vmid}, vmState)

	g.Expect(cmd.Dir).To(g.Equal("/var/lib/flintlock/vm/ns/test/344780b0-6249-11ec-90d6-0242ac120003"))
	g.Expect(cmd.Args).To(g.ContainElements("--config-file", vmState.ConfigPath(), "--metadata", vmState.MetadataPath()))
}

func encodedDefaultVendorData() string {
	return base64.StdEncoding.EncodeToString([]byte(defaultVendorData))
}

func TestMMDSMetadata_AddsDefaultVendorData(t *testing.T) {
	g.RegisterTestingT(t)

	specMetadata := map[string]string{"meta-data": "bWQ=", "user-data": "dWQ="}

	result := mmdsMetadata(specMetadata)

	g.Expect(result).To(g.Equal(map[string]string{
		"meta-data":   "bWQ=",
		"user-data":   "dWQ=",
		"vendor-data": encodedDefaultVendorData(),
	}))
	g.Expect(specMetadata).To(g.HaveLen(2))
	g.Expect(specMetadata).NotTo(g.HaveKey("vendor-data"))
}

func TestMMDSMetadata_KeepsCallerVendorData(t *testing.T) {
	g.RegisterTestingT(t)

	result := mmdsMetadata(map[string]string{"vendor-data": "Y3VzdG9t"})

	g.Expect(result).To(g.HaveKeyWithValue("vendor-data", "Y3VzdG9t"))
}

func TestMMDSMetadata_KeepsEmptyVendorData(t *testing.T) {
	g.RegisterTestingT(t)

	result := mmdsMetadata(map[string]string{"vendor-data": ""})

	g.Expect(result).To(g.HaveKeyWithValue("vendor-data", ""))
}

func TestMMDSMetadata_NilSpecMetadata(t *testing.T) {
	g.RegisterTestingT(t)

	result := mmdsMetadata(nil)

	g.Expect(result).To(g.Equal(map[string]string{"vendor-data": encodedDefaultVendorData()}))
}

func TestWriteMetadata_MMDSFileHasDefaultVendorData(t *testing.T) {
	g.RegisterTestingT(t)

	vmid, err := models.NewVMID("test", "ns", "344780b0-6249-11ec-90d6-0242ac120003")
	g.Expect(err).NotTo(g.HaveOccurred())

	fs := afero.NewMemMapFs()
	vmState := NewState(*vmid, "/var/lib/flintlock/vm", "/run/flintlock", fs)
	g.Expect(fs.MkdirAll(vmState.Root(), 0o755)).To(g.Succeed())

	vm := &models.MicroVM{ID: *vmid}
	vm.Spec.Metadata = map[string]string{
		"meta-data": base64.StdEncoding.EncodeToString([]byte("md")),
		"user-data": base64.StdEncoding.EncodeToString([]byte("ud")),
	}

	g.Expect(writeMetadata(vm, vmState)).To(g.Succeed())

	// fsState.Metadata reads the config file, so the MMDS file is read directly.
	data, err := afero.ReadFile(fs, vmState.MetadataPath())
	g.Expect(err).NotTo(g.HaveOccurred())

	written := Metadata{}
	g.Expect(json.Unmarshal(data, &written)).To(g.Succeed())
	g.Expect(written.Latest).To(g.HaveKeyWithValue("vendor-data", defaultVendorData))
	g.Expect(written.Latest).To(g.HaveKeyWithValue("user-data", "ud"))
	g.Expect(vm.Spec.Metadata).To(g.HaveLen(2))
}

func TestVmmConfig_MetadataKernelIP(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("enabled=%t", enabled), func(t *testing.T) {
			g.RegisterTestingT(t)

			vmid, err := models.NewVMID("test", "ns", "344780b0-6249-11ec-90d6-0242ac120003")
			g.Expect(err).NotTo(g.HaveOccurred())

			kernelDir := t.TempDir()
			g.Expect(os.WriteFile(filepath.Join(kernelDir, "vmlinux"), []byte("kernel"), 0o600)).To(g.Succeed())

			vm := &models.MicroVM{
				ID: *vmid,
				Spec: models.MicroVMSpec{
					VCPU:       1,
					MemoryInMb: 1024,
					Kernel:     models.Kernel{Filename: "vmlinux", AddNetworkConfig: true},
					RootVolume: models.Volume{ID: "root"},
					NetworkInterfaces: []models.NetworkInterface{{
						GuestDeviceName:       "eth0",
						Type:                  models.IfaceTypeTap,
						AllowMetadataRequests: true,
						GuestMAC:              "AA:FF:00:00:00:01",
						StaticAddress:         &models.StaticAddress{Address: "169.254.0.1/16"},
					}},
				},
				Status: models.MicroVMStatus{
					KernelMount: &models.Mount{Source: kernelDir},
					Volumes: models.VolumeStatuses{
						"root": &models.VolumeStatus{Mount: models.Mount{Source: "/root.img"}},
					},
					NetworkInterfaces: models.NetworkInterfaceStatuses{
						"eth0": &models.NetworkInterfaceStatus{HostDeviceName: "tap0"},
					},
				},
			}

			p := &fcProvider{config: &Config{MetadataKernelIP: enabled}, fs: afero.NewMemMapFs()}
			vmState := NewState(*vmid, "/var/lib/flintlock/vm", "/run/flintlock", p.fs)

			cfg, err := p.vmmConfig(vm, vmState)
			g.Expect(err).NotTo(g.HaveOccurred())

			params := strings.Fields(*cfg.BootSource.BootArgs)
			if enabled {
				g.Expect(params).To(g.ContainElement("ip=169.254.0.1:::255.255.0.0:localhost:eth0:off"))
			} else {
				g.Expect(params).NotTo(g.ContainElement(g.HavePrefix("ip=")))
			}
		})
	}
}

// routedVM returns a microvm on a routed interface whose link is built, with MMDS on the
// interface as the app sets it.
func routedVM(t *testing.T) (*models.MicroVM, *models.VMID) {
	t.Helper()

	vmid, err := models.NewVMID("test", "ns", "344780b0-6249-11ec-90d6-0242ac120003")
	g.Expect(err).NotTo(g.HaveOccurred())

	kernelDir := t.TempDir()
	g.Expect(os.WriteFile(filepath.Join(kernelDir, "vmlinux"), []byte("kernel"), 0o600)).To(g.Succeed())

	return &models.MicroVM{
		ID: *vmid,
		Spec: models.MicroVMSpec{
			VCPU:       1,
			MemoryInMb: 1024,
			Kernel:     models.Kernel{Filename: "vmlinux", AddNetworkConfig: true},
			RootVolume: models.Volume{ID: "root"},
			NetworkInterfaces: []models.NetworkInterface{{
				GuestDeviceName:       "eth0",
				Type:                  models.IfaceTypeTap,
				BridgeName:            models.RoutedNetworkPrefix + "infra",
				AllowMetadataRequests: true,
				GuestMAC:              "AA:FF:00:00:00:01",
				StaticAddress:         &models.StaticAddress{Address: "10.100.1.2/24"},
			}},
		},
		Status: models.MicroVMStatus{
			KernelMount: &models.Mount{Source: kernelDir},
			Volumes: models.VolumeStatuses{
				"root": &models.VolumeStatus{Mount: models.Mount{Source: "/root.img"}},
			},
			NetworkInterfaces: models.NetworkInterfaceStatuses{
				"eth0": &models.NetworkInterfaceStatus{
					HostDeviceName: "flnk00000000001",
					MACAddress:     "02:00:00:00:00:09",
					Namespace:      "/run/netns/flintlock-344780b0",
					TapName:        "tap0",
				},
			},
		},
	}, vmid
}

// TestVmmConfig_RoutedInterface checks that firecracker opens the tap of the link with its
// MAC, answers the metadata requests of the guest on it, and leaves the address of the guest
// to network-config, even with --firecracker-metadata-kernel-ip.
func TestVmmConfig_RoutedInterface(t *testing.T) {
	g.RegisterTestingT(t)

	vm, vmid := routedVM(t)
	p := &fcProvider{config: &Config{MetadataKernelIP: true}, fs: afero.NewMemMapFs()}
	vmState := NewState(*vmid, "/var/lib/flintlock/vm", "/run/flintlock", p.fs)

	cfg, err := p.vmmConfig(vm, vmState)
	g.Expect(err).NotTo(g.HaveOccurred())

	g.Expect(cfg.NetDevices).To(g.Equal([]NetworkInterfaceConfig{{
		IfaceID: "eth0", HostDevName: "tap0", GuestMAC: "02:00:00:00:00:09",
	}}))
	g.Expect(cfg.Mmds.NetworkInterfaces).To(g.Equal([]string{"eth0"}))

	params := strings.Fields(*cfg.BootSource.BootArgs)
	g.Expect(params).NotTo(g.ContainElement(g.HavePrefix("ip=")))

	var networkConfig string

	for _, param := range params {
		if value, ok := strings.CutPrefix(param, "network-config="); ok {
			networkConfig = value
		}
	}

	decoded, err := base64.StdEncoding.DecodeString(networkConfig)
	g.Expect(err).NotTo(g.HaveOccurred())
	g.Expect(string(decoded)).To(g.ContainSubstring("via: 169.254.1.1"))
	g.Expect(string(decoded)).To(g.ContainSubstring(`macaddress: "02:00:00:00:00:09"`))
}

// TestStartFirecrackerInRoutedNamespace starts a stand-in for firecracker for a microvm on a
// routed interface, attached and detached, and checks that it runs in the network namespace
// of the interface.
func TestStartFirecrackerInRoutedNamespace(t *testing.T) {
	g.RegisterTestingT(t)

	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}

	holder := exec.Command("sleep", "60")
	holder.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}

	if err := holder.Start(); err != nil {
		t.Skipf("making a network namespace: %v", err)
	}

	t.Cleanup(func() {
		_ = holder.Process.Kill()
		_, _ = holder.Process.Wait()
	})

	namespace := filepath.Join("/proc", fmt.Sprint(holder.Process.Pid), "ns/net")
	want, err := os.Readlink(namespace)
	g.Expect(err).NotTo(g.HaveOccurred())

	for _, detached := range []bool{false, true} {
		t.Run(fmt.Sprintf("detached=%t", detached), func(t *testing.T) {
			g.RegisterTestingT(t)

			vm, vmid := routedVM(t)
			vm.Status.NetworkInterfaces["eth0"].Namespace = namespace

			p := &fcProvider{config: &Config{}, fs: afero.NewOsFs()}
			vmState := NewState(*vmid, t.TempDir(), t.TempDir(), p.fs)
			g.Expect(p.fs.MkdirAll(vmState.Root(), 0o750)).To(g.Succeed())

			ns, err := shared.RoutedNamespace(vm)
			g.Expect(err).NotTo(g.HaveOccurred())

			proc, err := p.startFirecracker(exec.Command("sleep", "60"), vmState, ns, detached)
			g.Expect(err).NotTo(g.HaveOccurred())

			t.Cleanup(func() { _ = proc.Kill() })

			got, err := os.Readlink(filepath.Join("/proc", fmt.Sprint(proc.Pid), "ns/net"))
			g.Expect(err).NotTo(g.HaveOccurred())
			g.Expect(got).To(g.Equal(want))
		})
	}
}
