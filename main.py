"""Command-line entry point for CyberGuard AI."""
import argparse

from cyberguard.agent import run_assessment


def main():
    parser = argparse.ArgumentParser(
        description="CyberGuard AI - autonomous vulnerability research agent"
    )
    parser.add_argument(
        "goal",
        help='Example: "Investigate Apache HTTP Server vulnerabilities"',
    )
    parser.add_argument(
        "--simulate-failure", action="store_true",
        help="Make the first tool call fail, to demonstrate the agent "
             "recovering on its own",
    )
    parser.add_argument("--max-steps", type=int, default=12,
                        help="Safety limit on agent loop iterations")
    parser.add_argument("--model", default=None,
                        help="Override OPENAI_MODEL from .env")
    args = parser.parse_args()

    report = run_assessment(
        args.goal,
        simulate_failure=args.simulate_failure,
        max_steps=args.max_steps,
        model=args.model,
    )
    print("\n" + "=" * 72)
    print("FINAL SECURITY RESEARCH REPORT")
    print("=" * 72)
    print(report)


if __name__ == "__main__":
    main()
