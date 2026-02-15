from dataclasses import dataclass

@dataclass
class InterestingTable:
    """Class for defining a table with data we want to extract from a database"""
    name: str
    indexer_column: str
    interesting_columns: list[str]