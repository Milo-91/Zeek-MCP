import argparse  # Module for parsing command-line arguments
import logging   # Module for application logging
import pandas as pd  # Library for tabular data manipulation and analysis
from mcp.server.fastmcp import FastMCP  # Import the FastMCP class from the MCP package
import os        # Module for interacting with the operating system (files, directories)
import pandas as pd  # (Duplicate) Pandas for DataFrame operations
import re


# Configure module-level logger
logger = logging.getLogger(__name__)
# Create the main FastMCP instance to expose tools as endpoints
mcp = FastMCP("Zeek-MCP")

def parse_zeek_log(path):
    """
    Parse a single Zeek .log file:
      1. Read header lines starting with '#'
      2. Extract fields defined by the '#fields' header line
      3. Build a pandas DataFrame from the tabular data

    Args:
        path (str): Path to the Zeek .log file
    Returns:
        pd.DataFrame: Table with columns corresponding to Zeek fields
    Raises:
        ValueError: If the '#fields' header line is missing
    """
    headers = []     # List to collect header lines
    data_lines = []  # List of lists to collect data row values

    # Open the log file for reading
    with open(path, "r") as f:
        for line in f:
            line = line.strip()  # Remove whitespace and newline
            if line.startswith("#"):  # Zeek header lines start with '#'
                headers.append(line)
            elif line:
                # Split data rows by tab and add to list
                data_lines.append(line.split('\t'))

    # Find the '#fields' header to determine column names
    field_line = next((h for h in headers if h.startswith("#fields")), None)
    if not field_line:
        # Raise an error if '#fields' is missing
        raise ValueError(f"Missing '#fields' header in {path}")

    # Build column list by removing the '#fields\t' prefix
    columns = field_line.replace("#fields\t", "").split('\t')
    # Create a pandas DataFrame with the parsed data
    df = pd.DataFrame(data_lines, columns=columns)
    return df

@mcp.tool()
def file_info(file_path: str):
    """
    Return single file infomation. This tool can helpful before parse a large log file.

    Args:
        file_path (str): absolute file path
    
    Returns:
        dictionary: infomation about file_path, includes {file_size: size of the file, lines: number of lines of the file, columns: all headers of this log file}
    """
    try:
        if not os.path.exists(file_path):
            return f"[ERROR] no {file_path} in folder"
        stat_info = os.stat(file_path)
        result = {}
        
        # file size info
        result['file_size'] = stat_info.st_size
        
        # count number of lines
        with open(file_path, 'r') as file:
            line_count = sum(1 for _ in file)
        result['lines'] = line_count

        log = parse_zeek_log(file_path)
        result['columns'] = log.columns.to_list()

        return result
    except:
        return f"[ERROR] running file info at path: {file_path}"

@mcp.tool()
def parselog(logfile: str, start_index: int=-1, end_index: int=-1, columns_to_keep: list=[]):
    """
    MCP tool for parsing a single log file.
    Check this log file and token limitation to decide how many log you want to parse before you parse it.

    Args:
        logfile (str): Path to the .log file to be parsed
        start_index (int): start index of logfile
        end_index (int): end index of logfile
        columns_to_keep (list): enter which columns you want to keep
    Returns:
        dictionary: result from logfile
    """
    try:
        result = parse_zeek_log(logfile)
        if start_index != -1 and end_index != -1:
            result = result.iloc[[start_index, end_index]]
        if columns_to_keep:
            result[columns_to_keep]
        return result.to_dict(orient='records')
    except:
        return f"[ERROR] running parselog for log file: {logfile}"

@mcp.tool()
def find_logs_in_folder(folder: str="/opt/homebrew/Cellar/zeek/7.2.1/logs/current/"):
    """
    find all log files in the folder.

    Args:
        folder (str): Path to Zeek default log location
    Returns:
        list: all log files in folder
    """
    try:
        log_pattern = re.compile(r'^[^.]+.log')
        all_items = []
        for filename in os.listdir(folder):
                if os.path.isfile(os.path.join(folder, filename)) and bool(log_pattern.match(filename)):
                    all_items.append(os.path.join(folder, filename))      
        return all_items
    except:
        return f"[ERROR] running find logs in folder: {folder}"

def main():
    # Set up command-line argument parser
    parser = argparse.ArgumentParser(description="MCP server for mcp")
    parser.add_argument("--mcp-host", type=str, default="127.0.0.1",
                        help="Host to run MCP server on (only used for sse), default: 127.0.0.1")
    parser.add_argument("--mcp-port", type=int,
                        help="Port to run MCP server on (only used for sse), default: 8081")
    parser.add_argument("--transport", type=str, default="sse", choices=["stdio", "sse"],
                        help="Transport protocol for MCP, default: sse")
    args = parser.parse_args()

    # Use Server-Sent Events (SSE) transport
    if args.transport == "sse":
        try:
            # Configure basic logging at INFO level
            log_level = logging.INFO
            logging.basicConfig(level=log_level)
            logging.getLogger().setLevel(log_level)

            # Apply FastMCP settings based on arguments
            mcp.settings.log_level = "INFO"
            mcp.settings.host = args.mcp_host or "127.0.0.1"
            mcp.settings.port = args.mcp_port or 8081

            logger.info(f"Starting MCP server on http://{mcp.settings.host}:{mcp.settings.port}/sse")
            logger.info(f"Using transport: {args.transport}")

            # Start the MCP server with SSE transport
            mcp.run(transport="sse")
        except KeyboardInterrupt:
            logger.info("Server stopped by user")
        except Exception as e:
            logger.info(f"MCP Server: Unexpected error during runtime: {e}")
            sys.exit(1)
    else:
        # Run MCP in stdio transport mode
        mcp.run()

# Entry point of the script when executed directly
if __name__ == "__main__":
    main()
