"""Sentinel AI - Multi-agent SecOps Platform.

Orchestrates 5 specialized security agents through a Commander
to provide comprehensive security operations.
"""
import sys
from rich.console import Console
from rich.panel import Panel

from src.agents.commander import create_commander
from src.observability.datadog import init_datadog

console = Console()


def main():
    console.print(Panel.fit(
        "[bold cyan]SENTINEL AI[/bold cyan]\n"
        "Multi-Agent Security Operations Platform\n"
        "Powered by Amazon Bedrock + Strands Agents + Datadog",
        border_style="cyan"
    ))

    # Initialize Datadog observability
    init_datadog()

    # Create the Commander (orchestrates all agents)
    commander = create_commander()

    if len(sys.argv) > 1:
        # Single query mode
        query = " ".join(sys.argv[1:])
        console.print(f"\n[bold yellow]Query:[/bold yellow] {query}\n")
        result = commander(query)
        console.print(f"\n[bold green]Result:[/bold green]\n{result}")
    else:
        # Interactive mode
        console.print("\n[dim]Enter security queries. Type 'exit' to quit.[/dim]\n")
        while True:
            try:
                query = console.input("[bold cyan]sentinel>[/bold cyan] ")
                if query.lower() in ("exit", "quit", "q"):
                    break
                result = commander(query)
                console.print(f"\n{result}\n")
            except KeyboardInterrupt:
                break

    console.print("\n[dim]Sentinel AI shutting down.[/dim]")


if __name__ == "__main__":
    main()
