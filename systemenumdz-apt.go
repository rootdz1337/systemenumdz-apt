package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	netme "net"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"time"
	
	// Cross-platform system info
	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/host"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/net"
	"github.com/shirou/gopsutil/v3/process"
)

// SystemInfo holds all enumerated data
type SystemInfo struct {
	Timestamp        time.Time              `json:"timestamp"`
	Hostname         string                 `json:"hostname"`
	OS               OSInfo                 `json:"operating_system"`
	Hardware         HardwareInfo           `json:"hardware"`
	Network          NetworkInfo            `json:"network"`
	Users            UserInfo               `json:"users"`
	Processes        []ProcessInfo          `json:"processes"`
	Services         []ServiceInfo          `json:"services"`
	FileSystem       []FileSystemInfo       `json:"file_system"`
	Environment      map[string]string      `json:"environment_variables"`
	RunningTasks     []TaskInfo             `json:"running_tasks"`
	NetworkConnections []ConnectionInfo     `json:"network_connections"`
	InstalledSoftware []SoftwareInfo        `json:"installed_software"`
	ScheduledTasks    []ScheduledTaskInfo   `json:"scheduled_tasks"`
	SecurityProducts  []string              `json:"security_products"`
	InterestingFiles  []string              `json:"interesting_files"`
	Privileges        PrivilegeInfo         `json:"privileges"`
}

type OSInfo struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
	Kernel       string `json:"kernel"`
	BootTime     uint64 `json:"boot_time"`
	Uptime       string `json:"uptime"`
}

type HardwareInfo struct {
	CPUCount     int     `json:"cpu_count"`
	CPUModel     string  `json:"cpu_model"`
	CPUPercent   float64 `json:"cpu_percent"`
	MemoryTotal  uint64  `json:"memory_total_bytes"`
	MemoryUsed   uint64  `json:"memory_used_bytes"`
	MemoryFree   uint64  `json:"memory_free_bytes"`
	MemoryPercent float64 `json:"memory_percent"`
	SwapTotal    uint64  `json:"swap_total"`
	SwapUsed     uint64  `json:"swap_used"`
	DiskInfo     []DiskInfo `json:"disks"`
}

type DiskInfo struct {
	MountPoint string  `json:"mount_point"`
	Total      uint64  `json:"total_bytes"`
	Free       uint64  `json:"free_bytes"`
	Used       uint64  `json:"used_bytes"`
	Percent    float64 `json:"percent_used"`
}

type NetworkInfo struct {
	Interfaces    []InterfaceInfo `json:"interfaces"`
	IPAddresses   []string        `json:"ip_addresses"`
	DNServers     []string        `json:"dns_servers"`
	DefaultGateway string         `json:"default_gateway"`
	OpenPorts     []int           `json:"open_ports"`
}

type InterfaceInfo struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac_address"`
	Addresses []string `json:"ip_addresses"`
	IsUp      bool     `json:"is_up"`
}

type UserInfo struct {
	CurrentUser    string   `json:"current_user"`
	LocalUsers     []string `json:"local_users"`
	AdminUsers     []string `json:"admin_users"`
	LoggedInUsers  []string `json:"logged_in_users"`
	UserHomeDirs   []string `json:"user_home_directories"`
}

type ProcessInfo struct {
	PID     int32   `json:"pid"`
	Name    string  `json:"name"`
	CPU     float64 `json:"cpu_percent"`
	Memory  float32 `json:"memory_percent"`
	Status  string  `json:"status"`
	User    string  `json:"user"`
	Command string  `json:"command"`
}

type ServiceInfo struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	Description string `json:"description"`
	StartType   string `json:"start_type"`
}

type FileSystemInfo struct {
	Path        string    `json:"path"`
	Type        string    `json:"type"`
	SizeBytes   int64     `json:"size_bytes"`
	Modified    time.Time `json:"modified"`
	Permissions string    `json:"permissions"`
}

type TaskInfo struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	User        string `json:"user"`
	CPUPercent  float64 `json:"cpu_percent"`
	MemoryPercent float64 `json:"memory_percent"`
}

type ConnectionInfo struct {
	Protocol    string `json:"protocol"`
	LocalAddr   string `json:"local_address"`
	RemoteAddr  string `json:"remote_address"`
	State       string `json:"state"`
	PID         int32  `json:"pid"`
}

type SoftwareInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Vendor  string `json:"vendor"`
}

type ScheduledTaskInfo struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	NextRunTime string `json:"next_run_time"`
	Actions     string `json:"actions"`
}

type PrivilegeInfo struct {
	IsAdmin         bool     `json:"is_admin"`
	IsSystem        bool     `json:"is_system"`
	Groups          []string `json:"groups"`
	CanImpersonate  bool     `json:"can_impersonate"`
	Privileges      []string `json:"privileges"`
}

func main() {
	fmt.Println("\n" + strings.Repeat("=", 80))
	fmt.Println("🔍 LOCAL SYSTEM RECONNAISSANCE TOOL")
	fmt.Println(strings.Repeat("=", 80))
	
	info := collectAllInfo()
	
	// Print to console
	printPrettyInfo(info)
	
	// Save to JSON file
	saveToJSON(info, "system_recon.json")
	
	fmt.Println("\n✅ Recon complete! Full report saved to: system_recon.json")
}

func collectAllInfo() SystemInfo {
	info := SystemInfo{
		Timestamp: time.Now(),
	}
	
	fmt.Println("\n[+] Collecting system information...")
	
	// Basic system info
	info.Hostname = getHostname()
	info.OS = getOSInfo()
	info.Hardware = getHardwareInfo()
	info.Network = getNetworkInfo()
	info.Users = getUserInfo()
	info.Processes = getProcesses()
	info.Services = getServices()
	info.FileSystem = getInterestingFiles()
	info.Environment = getEnvironmentVars()
	info.RunningTasks = getRunningTasks()
	info.NetworkConnections = getNetworkConnections()
	info.InstalledSoftware = getInstalledSoftware()
	info.ScheduledTasks = getScheduledTasks()
	info.SecurityProducts = getSecurityProducts()
	info.InterestingFiles = findInterestingFiles()
	info.Privileges = getPrivileges()
	
	return info
}

func getHostname() string {
	hostname, err := os.Hostname()
	if err != nil {
		return "Unknown"
	}
	return hostname
}

func getOSInfo() OSInfo {
	info := OSInfo{}
	info.Architecture = runtime.GOARCH
	
	hostStat, err := host.Info()
	if err == nil {
		info.Name = hostStat.Platform
		info.Version = hostStat.PlatformVersion
		info.Kernel = hostStat.KernelVersion
		info.BootTime = hostStat.BootTime
		uptime := time.Now().Unix() - int64(hostStat.BootTime)
		info.Uptime = time.Duration(uptime).String()
	}
	
	return info
}

func getHardwareInfo() HardwareInfo {
	hw := HardwareInfo{}
	
	// CPU info
	cpuInfo, _ := cpu.Info()
	if len(cpuInfo) > 0 {
		hw.CPUModel = cpuInfo[0].ModelName
		hw.CPUCount = len(cpuInfo)
	}
	
	cpuPercent, _ := cpu.Percent(0, false)
	if len(cpuPercent) > 0 {
		hw.CPUPercent = cpuPercent[0]
	}
	
	// Memory info
	memInfo, _ := mem.VirtualMemory()
	if memInfo != nil {
		hw.MemoryTotal = memInfo.Total
		hw.MemoryUsed = memInfo.Used
		hw.MemoryFree = memInfo.Free
		hw.MemoryPercent = memInfo.UsedPercent
	}
	
	swapInfo, _ := mem.SwapMemory()
	if swapInfo != nil {
		hw.SwapTotal = swapInfo.Total
		hw.SwapUsed = swapInfo.Used
	}
	
	// Disk info
	partitions, _ := disk.Partitions(false)
	for _, p := range partitions {
		usage, _ := disk.Usage(p.Mountpoint)
		if usage != nil {
			hw.DiskInfo = append(hw.DiskInfo, DiskInfo{
				MountPoint: p.Mountpoint,
				Total:      usage.Total,
				Free:       usage.Free,
				Used:       usage.Used,
				Percent:    usage.UsedPercent,
			})
		}
	}
	
	return hw
}

func getNetworkInfo() NetworkInfo {
	netInfo := NetworkInfo{}
	
	// Network interfaces
	interfaces, _ := netme.Interfaces()
	for _, iface := range interfaces {
		addrs, _ := iface.Addrs()
		ipAddrs := []string{}
		for _, addr := range addrs {
			ipAddrs = append(ipAddrs, addr.String())
		}
		
		netInfo.Interfaces = append(netInfo.Interfaces, InterfaceInfo{
			Name:      iface.Name,
			MAC:       iface.HardwareAddr.String(),
			Addresses: ipAddrs,
			IsUp:      iface.Flags&netme.FlagUp != 0,
		})
	}
	
	// Get local IPs
	addrs, _ := netme.InterfaceAddrs()
	for _, addr := range addrs {
		netInfo.IPAddresses = append(netInfo.IPAddresses, addr.String())
	}
	
	// Get DNS servers (platform specific)
	if runtime.GOOS == "windows" {
		cmd := exec.Command("nslookup", "localhost")
		output, _ := cmd.Output()
		lines := strings.Split(string(output), "\n")
		for _, line := range lines {
			if strings.Contains(line, "Address:") && !strings.Contains(line, "#") {
				dns := strings.TrimSpace(strings.TrimPrefix(line, "Address:"))
				if dns != "127.0.0.1" && dns != "::1" {
					netInfo.DNServers = append(netInfo.DNServers, dns)
				}
			}
		}
	}
	
	return netInfo
}

func getUserInfo() UserInfo {
	userInfo := UserInfo{}
	
	// Current user
	currentUser, err := user.Current()
	if err == nil {
		userInfo.CurrentUser = currentUser.Username
		userInfo.UserHomeDirs = append(userInfo.UserHomeDirs, currentUser.HomeDir)
	}
	
	// Local users (Windows)
	if runtime.GOOS == "windows" {
		cmd := exec.Command("net", "user")
		output, err := cmd.Output()
		if err == nil {
			lines := strings.Split(string(output), "\n")
			for _, line := range lines {
				fields := strings.Fields(line)
				for _, field := range fields {
					if len(field) > 0 && !strings.Contains(field, "---") && !strings.Contains(field, "user") {
						userInfo.LocalUsers = append(userInfo.LocalUsers, field)
					}
				}
			}
		}
		
		// Admin users
		cmd = exec.Command("net", "localgroup", "Administrators")
		output, _ = cmd.Output()
		lines := strings.Split(string(output), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if len(line) > 0 && !strings.Contains(line, "---") && !strings.Contains(line, "comment") {
				userInfo.AdminUsers = append(userInfo.AdminUsers, line)
			}
		}
	} else {
		// Linux/Unix
		file, _ := os.Open("/etc/passwd")
		defer file.Close()
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := scanner.Text()
			parts := strings.Split(line, ":")
			if len(parts) > 0 && parts[0] != "" {
				userInfo.LocalUsers = append(userInfo.LocalUsers, parts[0])
			}
		}
	}
	
	return userInfo
}

func getProcesses() []ProcessInfo {
	var processes []ProcessInfo
	
	pids, err := process.Pids()
	if err != nil {
		return processes
	}
	
	for _, pid := range pids[:min(100, len(pids))] { // Limit to 100 processes for performance
		p, err := process.NewProcess(pid)
		if err != nil {
			continue
		}
		
		name, _ := p.Name()
		cpu, _ := p.CPUPercent()
		mem, _ := p.MemoryPercent()
		status, _ := p.Status()
		username, _ := p.Username()
		cmdline, _ := p.Cmdline()
		
		processes = append(processes, ProcessInfo{
			PID:     pid,
			Name:    name,
			CPU:     cpu,
			Memory:  mem,
			Status:  strings.Join(status, ","),
			User:    username,
			Command: cmdline,
		})
	}
	
	return processes
}

func getServices() []ServiceInfo {
	var services []ServiceInfo
	
	if runtime.GOOS == "windows" {
		cmd := exec.Command("sc", "query", "state=all")
		output, err := cmd.Output()
		if err == nil {
			lines := strings.Split(string(output), "\n")
			var currentService ServiceInfo
			
			for _, line := range lines {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "SERVICE_NAME:") {
					if currentService.Name != "" {
						services = append(services, currentService)
					}
					currentService = ServiceInfo{Name: strings.TrimPrefix(line, "SERVICE_NAME: ")}
				} else if strings.Contains(line, "STATE") && strings.Contains(line, "RUNNING") {
					currentService.Status = "Running"
				} else if strings.Contains(line, "STATE") && strings.Contains(line, "STOPPED") {
					currentService.Status = "Stopped"
				}
			}
			if currentService.Name != "" {
				services = append(services, currentService)
			}
		}
	}
	
	return services
}

func getInterestingFiles() []FileSystemInfo {
	var files []FileSystemInfo
	
	// Check common interesting paths
	paths := []string{
		"/etc/passwd",
		"/etc/shadow",
		"/etc/hosts",
		"/etc/hostname",
		"/var/log/auth.log",
		"/var/log/syslog",
		"C:\\Windows\\System32\\config\\SAM",
		"C:\\Windows\\System32\\config\\SYSTEM",
		"C:\\Windows\\System32\\drivers\\etc\\hosts",
		"C:\\Users\\Administrator\\Desktop\\",
		"C:\\Users\\Administrator\\Documents\\",
		"/root/.bash_history",
		"/home/",
	}
	
	for _, path := range paths {
		info, err := os.Stat(path)
		if err == nil {
			fileInfo := FileSystemInfo{
				Path:      path,
				SizeBytes: info.Size(),
				Modified:  info.ModTime(),
				Permissions: info.Mode().String(),
			}
			
			if info.IsDir() {
				fileInfo.Type = "Directory"
			} else {
				fileInfo.Type = "File"
			}
			
			files = append(files, fileInfo)
		}
	}
	
	return files
}

func getEnvironmentVars() map[string]string {
	env := make(map[string]string)
	for _, e := range os.Environ() {
		pair := strings.SplitN(e, "=", 2)
		if len(pair) == 2 {
			env[pair[0]] = pair[1]
		}
	}
	return env
}

func getRunningTasks() []TaskInfo {
	var tasks []TaskInfo
	
	processes, _ := process.Processes()
	for _, p := range processes[:min(50, len(processes))] {
		name, _ := p.Name()
		cpu, _ := p.CPUPercent()
		mem, _ := p.MemoryPercent()
		status, _ := p.Status()
		
		tasks = append(tasks, TaskInfo{
			Name:         name,
			Status:       strings.Join(status, ","),
			CPUPercent:   cpu,
			MemoryPercent: float64(mem),
		})
	}
	
	return tasks
}

func getNetworkConnections() []ConnectionInfo {
	var connections []ConnectionInfo
	
	conns, err := net.Connections("all")
	if err != nil {
		return connections
	}
	
        for _, conn := range conns[:min(50, len(conns))] {
    // Convert protocol type to string
    protocol := "unknown"
    switch conn.Type {
    case 1: // TCP
        protocol = "tcp"
    case 2: // UDP
        protocol = "udp"
    case 3: // TCP6
        protocol = "tcp6"
    case 4: // UDP6
        protocol = "udp6"
    }
    
    connections = append(connections, ConnectionInfo{
        Protocol:   protocol,
        LocalAddr:  fmt.Sprintf("%s:%d", conn.Laddr.IP, conn.Laddr.Port),
        RemoteAddr: fmt.Sprintf("%s:%d", conn.Raddr.IP, conn.Raddr.Port),
        State:      conn.Status,
        PID:        conn.Pid,
    })
}

	
	return connections
}

func getInstalledSoftware() []SoftwareInfo {
	var software []SoftwareInfo
	
	if runtime.GOOS == "windows" {
		// Query Windows registry for installed software
		cmd := exec.Command("powershell", "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Select-Object DisplayName, DisplayVersion, Publisher")
		output, err := cmd.Output()
		if err == nil {
			lines := strings.Split(string(output), "\n")
			for _, line := range lines[3:] { // Skip header
				parts := strings.Fields(line)
				if len(parts) > 0 && parts[0] != "" {
					software = append(software, SoftwareInfo{
						Name:    strings.Join(parts[:min(3, len(parts))], " "),
						Version: "",
						Vendor:  "",
					})
				}
			}
		}
	}
	
	return software
}

func getScheduledTasks() []ScheduledTaskInfo {
	var tasks []ScheduledTaskInfo
	
	if runtime.GOOS == "windows" {
		cmd := exec.Command("schtasks", "/query", "/fo", "csv", "/v")
		output, err := cmd.Output()
		if err == nil {
			lines := strings.Split(string(output), "\n")
			for i, line := range lines {
				if i > 0 && line != "" {
					parts := strings.Split(line, ",")
					if len(parts) > 0 {
						tasks = append(tasks, ScheduledTaskInfo{
							Name: strings.Trim(parts[0], "\""),
							Status: strings.Trim(parts[1], "\""),
						})
					}
				}
			}
		}
	}
	
	return tasks
}

func getSecurityProducts() []string {
	var products []string
	
	// Common AV/EDR process names to check
	avProcesses := []string{
		"MsMpEng.exe", // Windows Defender
		"avp.exe",      // Kaspersky
		"ccSvcHst.exe", // Symantec
		"McAfee",       // McAfee
		"Sophos",
		"CrowdStrike",
		"SentinelAgent",
	}
	
	processes, _ := process.Processes()
	for _, proc := range processes {
		name, _ := proc.Name()
		for _, av := range avProcesses {
			if strings.Contains(strings.ToLower(name), strings.ToLower(av)) {
				products = append(products, name)
			}
		}
	}
	
	return products
}

func findInterestingFiles() []string {
	var files []string
	
	// Search for interesting file patterns
	searchPaths := []string{
		os.Getenv("USERPROFILE"),
		os.Getenv("HOMEDRIVE") + os.Getenv("HOMEPATH"),
		"/home",
		"/root",
	}
	
	patterns := []string{
		"*.key",
		"*.pem",
		"*.crt",
		"*password*",
		"*credential*",
		"*.kdbx", // Keepass
		"config.json",
		".env",
		"id_rsa",
		"web.config",
	}
	
	for _, path := range searchPaths {
		if path == "" {
			continue
		}
		
		for _, pattern := range patterns {
			searchPath := path + string(os.PathSeparator) + "**" + string(os.PathSeparator) + pattern
			// Use find command on Unix or dir on Windows
			var cmd *exec.Cmd
			if runtime.GOOS == "windows" {
				cmd = exec.Command("where", "/R", path, pattern)
			} else {
				cmd = exec.Command("find", searchPath, "-type", "f")
			}
			
			output, _ := cmd.Output()
			if len(output) > 0 {
				files = append(files, strings.Split(string(output), "\n")...)
			}
		}
	}
	
	return files
}

func getPrivileges() PrivilegeInfo {
	priv := PrivilegeInfo{}
	
	// Check admin status
	currentUser, err := user.Current()
	if err == nil {
		if runtime.GOOS == "windows" {
			cmd := exec.Command("net", "localgroup", "Administrators")
			output, _ := cmd.Output()
			priv.IsAdmin = strings.Contains(string(output), currentUser.Username)
		} else {
			priv.IsAdmin = currentUser.Uid == "0"
		}
	}
	
	// Get user groups
	if runtime.GOOS == "windows" {
		cmd := exec.Command("whoami", "/groups")
		output, _ := cmd.Output()
		lines := strings.Split(string(output), "\n")
		for _, line := range lines {
			if strings.Contains(line, "S-1-5-32-544") { // Admin group SID
				priv.Groups = append(priv.Groups, "Administrators")
			}
			if strings.Contains(line, "SeImpersonatePrivilege") {
				priv.CanImpersonate = true
				priv.Privileges = append(priv.Privileges, "SeImpersonatePrivilege")
			}
			if strings.Contains(line, "SeDebugPrivilege") {
				priv.Privileges = append(priv.Privileges, "SeDebugPrivilege")
			}
		}
	}
	
	return priv
}

func printPrettyInfo(info SystemInfo) {
	fmt.Println("\n" + strings.Repeat("=", 80))
	fmt.Println("📊 SYSTEM INFORMATION REPORT")
	fmt.Println(strings.Repeat("=", 80))
	
	fmt.Printf("\n🖥️  HOSTNAME: %s\n", info.Hostname)
	fmt.Printf("⏰ TIMESTAMP: %s\n", info.Timestamp.Format("2006-01-02 15:04:05"))
	
	fmt.Println("\n" + strings.Repeat("-", 40))
	fmt.Println("💻 OPERATING SYSTEM")
	fmt.Println(strings.Repeat("-", 40))
	fmt.Printf("  OS: %s\n", info.OS.Name)
	fmt.Printf("  Version: %s\n", info.OS.Version)
	fmt.Printf("  Architecture: %s\n", info.OS.Architecture)
	fmt.Printf("  Kernel: %s\n", info.OS.Kernel)
	fmt.Printf("  Uptime: %s\n", info.OS.Uptime)
	
	fmt.Println("\n" + strings.Repeat("-", 40))
	fmt.Println("🖥️  HARDWARE")
	fmt.Println(strings.Repeat("-", 40))
	fmt.Printf("  CPU: %s (%d cores)\n", info.Hardware.CPUModel, info.Hardware.CPUCount)
	fmt.Printf("  CPU Usage: %.1f%%\n", info.Hardware.CPUPercent)
	fmt.Printf("  Memory: %.2f GB / %.2f GB (%.1f%%)\n", 
		float64(info.Hardware.MemoryUsed)/1e9, 
		float64(info.Hardware.MemoryTotal)/1e9,
		info.Hardware.MemoryPercent)
	
	for _, disk := range info.Hardware.DiskInfo {
		fmt.Printf("  Disk %s: %.2f GB / %.2f GB (%.1f%%)\n", 
			disk.MountPoint,
			float64(disk.Used)/1e9,
			float64(disk.Total)/1e9,
			disk.Percent)
	}
	
	fmt.Println("\n" + strings.Repeat("-", 40))
	fmt.Println("🌐 NETWORK")
	fmt.Println(strings.Repeat("-", 40))
	for _, iface := range info.Network.Interfaces {
		if iface.IsUp {
			fmt.Printf("  Interface: %s (%s)\n", iface.Name, iface.MAC)
			for _, ip := range iface.Addresses {
				fmt.Printf("    IP: %s\n", ip)
			}
		}
	}
	
	fmt.Println("\n" + strings.Repeat("-", 40))
	fmt.Println("👥 USERS & PRIVILEGES")
	fmt.Println(strings.Repeat("-", 40))
	fmt.Printf("  Current User: %s\n", info.Users.CurrentUser)
	fmt.Printf("  Is Admin: %v\n", info.Privileges.IsAdmin)
	fmt.Printf("  Can Impersonate: %v\n", info.Privileges.CanImpersonate)
	if len(info.Privileges.Privileges) > 0 {
		fmt.Printf("  Special Privileges: %v\n", info.Privileges.Privileges)
	}
	fmt.Printf("  Local Users Found: %d\n", len(info.Users.LocalUsers))
	fmt.Printf("  Admin Users: %v\n", info.Users.AdminUsers)
	
	fmt.Println("\n" + strings.Repeat("-", 40))
	fmt.Println("🛡️  SECURITY")
	fmt.Println(strings.Repeat("-", 40))
	if len(info.SecurityProducts) > 0 {
		fmt.Printf("  Detected Security Products: %v\n", info.SecurityProducts)
	} else {
		fmt.Println("  No known AV/EDR processes detected")
	}
	
	fmt.Println("\n" + strings.Repeat("-", 40))
	fmt.Println("📂 INTERESTING FILES")
	fmt.Println(strings.Repeat("-", 40))
	for i, file := range info.InterestingFiles {
		if i < 10 { // Show first 10
			fmt.Printf("  %s\n", file)
		}
	}
	if len(info.InterestingFiles) > 10 {
		fmt.Printf("  ... and %d more files\n", len(info.InterestingFiles)-10)
	}
	
	fmt.Println("\n" + strings.Repeat("-", 40))
	fmt.Println("⚙️  TOP PROCESSES (by CPU)")
	fmt.Println(strings.Repeat("-", 40))
	for i, proc := range info.Processes {
		if i < 15 {
			fmt.Printf("  PID %d: %s (CPU: %.1f%%, MEM: %.1f%%) - %s\n", 
				proc.PID, proc.Name, proc.CPU, proc.Memory, proc.Status)
		}
	}
	
	// Security recommendations
	fmt.Println("\n" + strings.Repeat("=", 80))
	fmt.Println("🔒 SECURITY RECOMMENDATIONS")
	fmt.Println(strings.Repeat("=", 80))
	
	if info.Privileges.IsAdmin {
		fmt.Println("  ⚠️  WARNING: Running with Administrator privileges!")
	}
	
	if info.Privileges.CanImpersonate {
		fmt.Println("  ⚠️  WARNING: SeImpersonatePrivilege detected - Potentially vulnerable to privilege escalation!")
	}
	
	if len(info.SecurityProducts) == 0 {
		fmt.Println("  ⚠️  No security products detected - System may be vulnerable!")
	}
	
	if len(info.InterestingFiles) > 0 {
		fmt.Printf("  ⚠️  Found %d potentially interesting files - Review manually\n", len(info.InterestingFiles))
	}
}

func saveToJSON(info SystemInfo, filename string) {
	jsonData, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		fmt.Printf("Error saving JSON: %v\n", err)
		return
	}
	
	err = os.WriteFile(filename, jsonData, 0644)
	if err != nil {
		fmt.Printf("Error writing file: %v\n", err)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
