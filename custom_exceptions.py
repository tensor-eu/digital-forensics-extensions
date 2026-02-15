import logging

class BackupFolderNotFoundError(Exception):
    def __init__(self, msg= None):
        if msg != None:
            self.msg = msg
            logging.warning(self.msg)

    def __str__(self):
        return self.msg

class BackupFileNotFoundError(Exception):
    def __init__(self, msg= None):
        if msg != None:
            self.msg = msg
            logging.warning(self.msg)

    def __str__(self):
        return self.msg

class DatabaseError(Exception):
    def __init__(self, msg= None):
        if msg != None:
            self.msg = msg
            logging.warning(self.msg)

    def __str__(self):
        return self.msg

class TableNotFoundError(Exception):
    def __init__(self, msg= None):
        if msg != None:
            self.msg = msg
            logging.warning(self.msg)

    def __str__(self):
        return self.msg

class MissingDBTableError(Exception):
    def __init__(self, msg= None):
        if msg != None:
            self.msg = msg
            logging.warning(self.msg)

    def __str__(self):
        return self.msg

class PaddingError(ValueError):
    def __init__(self, msg= None):
        if msg != None:
            self.msg = msg
            logging.warning(self.msg)

    def __str__(self):
        return self.msg
