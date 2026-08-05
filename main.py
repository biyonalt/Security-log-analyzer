"""
Main entry point for Python Log Analyzer.
Responsible for parsing CLI arguments, setting up logs, displaying the startup banner,
and orchestrating the LogEngine and ReportGenerator.
"""

import argparse
import sys
import logging
from datetime import datetime

from utils import setup_logging, validate_file_path, colorize
from engine import LogEngine
from report import ReportGenerator

# Setup module logger
logger = logging.getLogger(__name__)

def print_banner() -> None:
    """Prints a beautiful colored ASCII startup banner for the CLI tool."""
    banner_border = "======================================="
    banner_title =  "         PYTHON LOG ANALYZER           "
    banner_sub =    "    Cybersecurity Log & Audit Tool     "
    
    colored_border = colorize(banner_border, "cyan")
    colored_title = colorize(banner_title, "bright_cyan")
    colored_sub = colorize(banner_sub, "white")
    
    print(colored_border)
    print(colored_title)
    print(colored_sub)
    print(colored_border)
    print()

def main() -> None:
    """Parses command-line arguments and runs the analyzer workflow."""
    parser = argparse.ArgumentParser(
        description="Python Log Analyzer - Cybersecurity Log Audit Tool.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples of usage:
  python main.py logs/sample.log
  python main.py --file logs/auth.log --level WARNING
  python main.py logs/apache.log --ip 192.168.1.10 --export json
  python main.py logs/sample.log --search backup --export all
        """
    )
    
    # Path argument (can be positional OR specified via --file / -f)
    parser.add_argument(
        "positional_file",
        nargs="?",
        default=None,
        help="Path to the log file to analyze (positional)."
    )
    parser.add_argument(
        "-f", "--file",
        dest="flag_file",
        default=None,
        help="Path to the log file to analyze (flag)."
    )
    
    # Filtering options
    parser.add_argument(
        "-l", "--level",
        choices=["INFO", "WARNING", "ERROR", "CRITICAL"],
        help="Filter logs by a specific level (INFO, WARNING, ERROR, CRITICAL)."
    )
    parser.add_argument(
        "--ip",
        help="Filter logs by a specific source IP address."
    )
    parser.add_argument(
        "-d", "--date",
        help="Filter logs by date (format: YYYY-MM-DD)."
    )
    parser.add_argument(
        "-s", "--search",
        help="Search for a specific case-insensitive keyword or pattern inside log entries."
    )
    
    # Output and exports
    parser.add_argument(
        "-e", "--export",
        choices=["csv", "json", "txt", "all"],
        help="Export report results inside 'reports/' directory in specified formats."
    )
    parser.add_argument(
        "-o", "--output-dir",
        default="reports",
        help="Custom output directory for exported reports (default: 'reports')."
    )
    
    # Verbosity (Internal log levels)
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose debugging logs to console."
    )
    
    args = parser.parse_args()
    
    # Setup project logging level
    setup_logging(verbose=args.verbose)
    
    # Determine which file path to use
    log_filepath = args.flag_file or args.positional_file
    
    # Print startup banner
    print_banner()
    
    if not log_filepath:
        logger.error("No log file path provided. Please specify a log file.")
        parser.print_help()
        sys.exit(1)
        
    # Validate file path
    if not validate_file_path(log_filepath):
        logger.critical(f"Aborting execution due to invalid or unreadable file: {log_filepath}")
        sys.exit(1)
        
    # Execute analysis engine
    try:
        engine = LogEngine(log_filepath)
        
        # Load entries
        logger.info("Initializing log parser...")
        total_loaded = engine.load_logs()
        if total_loaded == 0:
            logger.warning(f"File '{log_filepath}' appears to be empty. No entries parsed.")
            
        # Apply filters if requested
        if args.level or args.ip or args.date or args.search:
            logger.info("Applying requested filters to log entries...")
            total_filtered = engine.apply_filters(
                level=args.level,
                ip=args.ip,
                date_str=args.date,
                keyword=args.search
            )
            logger.info(f"Filtering completed. {total_filtered} of {total_loaded} entries match filters.")
        else:
            total_filtered = total_loaded
            
        # Generate statistics
        logger.info("Compiling log analytical metrics...")
        stats = engine.generate_statistics()
        
        # Generate and print the report
        reporter = ReportGenerator(engine.filtered_entries, stats)
        reporter.print_to_terminal()
        
        # Exporting reports if configured
        if args.export:
            export_format = args.export.lower()
            timestamp_suffix = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename_base = f"audit_report_{timestamp_suffix}"
            
            logger.info(f"Exporting audit report in '{export_format}' format(s)...")
            
            exported_paths = []
            if export_format in ("txt", "all"):
                txt_path = reporter.export_to_txt(args.output_dir, f"{filename_base}.txt")
                exported_paths.append(txt_path)
            if export_format in ("json", "all"):
                json_path = reporter.export_to_json(args.output_dir, f"{filename_base}.json")
                exported_paths.append(json_path)
            if export_format in ("csv", "all"):
                csv_path = reporter.export_to_csv(args.output_dir, f"{filename_base}.csv")
                exported_paths.append(csv_path)
                
            print()
            success_msg = colorize(f"✓ Success! Reports exported to:", "bright_green")
            print(success_msg)
            for path in exported_paths:
                print(f"  - {path}")
                
    except Exception as e:
        logger.exception(f"An unexpected error occurred during execution: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
