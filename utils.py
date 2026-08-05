"""
Utility module for Python Log Analyzer.
Contains logging setup, color helpers using colorama, and file/directory validations.
"""

import os
import logging
from typing import Any
from colorama import init, Fore, Style

# Initialize colorama for cross-platform colored terminal output
init(autoreset=True)

def setup_logging(verbose: bool = False) -> None:
    """
    Configures the project-wide logging settings.
    
    Args:
        verbose (bool): If True, sets logging level to DEBUG. Otherwise INFO.
    """
    log_level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )
    logging.debug("Logging initialized in debug mode.")

def colorize(text: str, color: str) -> str:
    """
    Wraps text with colorama color codes.
    
    Args:
        text (str): The text to colorize.
        color (str): The name of the color (e.g., 'red', 'green', 'yellow', 'cyan', 'blue', 'magenta').
        
    Returns:
        str: Colorized string.
    """
    color_map = {
        "red": Fore.RED,
        "green": Fore.GREEN,
        "yellow": Fore.YELLOW,
        "blue": Fore.BLUE,
        "magenta": Fore.MAGENTA,
        "cyan": Fore.CYAN,
        "white": Fore.WHITE,
        "bright_red": Fore.LIGHTRED_EX,
        "bright_yellow": Fore.LIGHTYELLOW_EX,
        "bright_green": Fore.LIGHTGREEN_EX,
        "bright_cyan": Fore.LIGHTCYAN_EX
    }
    
    prefix = color_map.get(color.lower(), "")
    if prefix:
        return f"{prefix}{text}{Style.RESET_ALL}"
    return text

def validate_file_path(filepath: str) -> bool:
    """
    Checks if a file exists and is readable.
    
    Args:
        filepath (str): Path to the file.
        
    Returns:
        bool: True if the file exists and is readable, False otherwise.
    """
    if not filepath:
        logging.error("No file path provided.")
        return False
        
    if not os.path.exists(filepath):
        logging.error(f"File not found: {filepath}")
        return False
        
    if not os.path.isfile(filepath):
        logging.error(f"Path is a directory, not a file: {filepath}")
        return False
        
    if not os.access(filepath, os.R_OK):
        logging.error(f"File is not readable (insufficient permissions): {filepath}")
        return False
        
    return True

def ensure_directory(directory_path: str) -> None:
    """
    Ensures a directory exists, creating it if necessary.
    
    Args:
        directory_path (str): The directory path to verify/create.
    """
    if directory_path and not os.path.exists(directory_path):
        try:
            os.makedirs(directory_path, exist_ok=True)
            logging.info(f"Created directory: {directory_path}")
        except Exception as e:
            logging.error(f"Failed to create directory {directory_path}: {e}")
            raise
