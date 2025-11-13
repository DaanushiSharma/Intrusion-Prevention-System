#!/usr/bin/env python3
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
import argparse
import threading
import time
import subprocess
import os

console = Console()

# Global flags to control detector threads
arp_running = False
syn_running = False

def display_banner():
    banner_text = Text()
    banner_text.append("🚀 ", style="bold red")
    banner_text.append("INTRUSION PREVENTION SYSTEM", style="bold cyan")
    banner_text.append(" 🚀", style="bold red")
    
    console.print(Panel.fit(
        banner_text,
        subtitle="[green]ARP Spoofing & SYN Flood Detection[/green]",
        border_style="blue",
        padding=(1, 2)
    ))

def show_status():
    status_table = Table(show_header=True, header_style="bold magenta")
    status_table.add_column("Detector", style="cyan", width=20)
    status_table.add_column("Status", width=15)
    status_table.add_column("Action", style="yellow")
    
    arp_status = "🟢 RUNNING" if arp_running else "🔴 STOPPED"
    syn_status = "🟢 RUNNING" if syn_running else "🔴 STOPPED"
    
    status_table.add_row("ARP Spoof Detector", arp_status, "Auto-blocks MAC spoofing")
    status_table.add_row("SYN Flood Detector", syn_status, "Blocks flood attacks")
    
    console.print(Panel.fit(status_table, title="[bold]System Status[/bold]"))

def show_menu():
    menu_table = Table(title="[bold]Control Panel[/bold]", show_header=False, box=None)
    menu_table.add_column("Key", style="bold cyan", width=8)
    menu_table.add_column("Action", style="white")
    
    menu_table.add_row("1", "▶️  Start ARP Detector")
    menu_table.add_row("2", "▶️  Start SYN Detector") 
    menu_table.add_row("3", "🔄 Start All Detectors")
    menu_table.add_row("4", "⏹️  Stop All Detectors")
    menu_table.add_row("5", "📊 View Live Logs")
    menu_table.add_row("6", "🧹 Clear Logs")
    menu_table.add_row("7", "🛡️  View Firewall Rules")
    menu_table.add_row("8", "❌ Exit")
    
    console.print(Panel.fit(menu_table, border_style="green"))

def view_logs():
    try:
        with open("ips_logs.txt", "r") as f:
            logs = f.read().strip()
            if logs:
                console.print(Panel.fit(logs, title="[bold]Attack Logs[/bold]", border_style="yellow"))
            else:
                console.print("[yellow]No logs found.[/yellow]")
    except FileNotFoundError:
        console.print("[red]Log file not found.[/red]")

def clear_logs():
    try:
        open("ips_logs.txt", "w").close()
        console.print("[green]Logs cleared successfully![/green]")
    except Exception as e:
        console.print(f"[red]Error clearing logs: {e}[/red]")

def view_firewall():
    try:
        result = subprocess.run(["sudo", "iptables", "-L", "--line-numbers"], 
                              capture_output=True, text=True)
        if result.returncode == 0:
            console.print(Panel.fit(result.stdout, title="[bold]iptables Rules[/bold]", border_style="red"))
        else:
            console.print("[red]Error accessing iptables. Run with sudo?[/red]")
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")

def start_arp_monitor():
    from arp_detector import detect_spoof
    from scapy.all import sniff
    print("[*] Starting ARP Spoof Detector...")
    sniff(filter="arp", prn=detect_spoof, store=0)

def start_syn_monitor():
    from syn_detector import detect_syn_flood
    from scapy.all import sniff
    print("[*] Starting SYN Flood Detector...")
    sniff(filter="tcp", prn=detect_syn_flood, store=0)

def start_arp_detector():
    global arp_running
    if not arp_running:
        arp_running = True
        arp_thread = threading.Thread(target=start_arp_monitor, daemon=True)
        arp_thread.start()
        console.print("[green]✅ ARP Spoof Detector started![/green]")
    else:
        console.print("[yellow]⚠️ ARP Detector already running.[/yellow]")

def start_syn_detector():
    global syn_running
    if not syn_running:
        syn_running = True
        syn_thread = threading.Thread(target=start_syn_monitor, daemon=True)
        syn_thread.start()
        console.print("[green]✅ SYN Flood Detector started![/green]")
    else:
        console.print("[yellow]⚠️ SYN Detector already running.[/yellow]")

def stop_all_detectors():
    global arp_running, syn_running
    arp_running = False
    syn_running = False
    console.print("[yellow]🛑 All detectors stopping...[/yellow]")

def main():
    # Clear screen and display banner
    os.system('clear')
    display_banner()
    
    # Parse command line arguments
    parser = argparse.ArgumentParser(description="IPS CLI")
    parser.add_argument("--arp", action="store_true", help="Start ARP detector")
    parser.add_argument("--syn", action="store_true", help="Start SYN detector")
    parser.add_argument("--all", action="store_true", help="Start all detectors")
    args = parser.parse_args()

    # Command line mode
    if args.arp or args.syn or args.all:
        console.print("[bold]Starting in command line mode...[/bold]")
        if args.arp or args.all:
            start_arp_detector()
        if args.syn or args.all:
            start_syn_detector()
        
        # Keep running
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            console.print("[red]Stopping detectors...[/red]")
    
    # Interactive mode
    else:
        while True:
            show_status()
            show_menu()
            
            choice = input("\nSelect an option (1-8): ").strip()
            
            if choice == "1":
                start_arp_detector()
            elif choice == "2":
                start_syn_detector()
            elif choice == "3":
                start_arp_detector()
                start_syn_detector()
            elif choice == "4":
                stop_all_detectors()
            elif choice == "5":
                view_logs()
            elif choice == "6":
                clear_logs()
            elif choice == "7":
                view_firewall()
            elif choice == "8":
                console.print("[red]👋 Exiting IPS. Stay secure![/red]")
                break
            else:
                console.print("[red]❌ Invalid choice! Please select 1-8.[/red]")
            
            input("\nPress Enter to continue...")
            os.system('clear')
            display_banner()

if __name__ == "__main__":
    main()
