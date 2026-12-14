from .auth import AuthCollector
from .files import FileIntegrityCollector
from .network import NetworkCollector
from .persistence import PersistenceCollector
from .process import ProcessCollector

ALL = [ProcessCollector, NetworkCollector, FileIntegrityCollector, PersistenceCollector, AuthCollector]
