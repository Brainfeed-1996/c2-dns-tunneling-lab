from abc import ABC, abstractmethod
from typing import Dict, Any

class ScoringStrategy(ABC):
    @abstractmethod
    def calculate(self, agg: Any) -> float:
        pass

class HeuristicScoringStrategy(ScoringStrategy):
    def calculate(self, agg: Any) -> float:
        if agg.total == 0:
            return 0.0
        nxd_rate = agg.nxdomain / agg.total
        uniq_rate = len(agg.unique_qnames) / agg.total
        s = 0.0
        s += min(30.0, (agg.max_qname_len / 120.0) * 30.0)
        s += min(20.0, (agg.max_label_len / 63.0) * 20.0)
        s += min(25.0, (agg.max_entropy / 5.0) * 25.0)
        s += min(15.0, nxd_rate * 40.0)
        s += min(15.0, uniq_rate * 30.0)
        return s

class AggressiveScoringStrategy(ScoringStrategy):
    def calculate(self, agg: Any) -> float:
        # Heavily weights entropy and unique queries
        if agg.total == 0:
            return 0.0
        return (agg.max_entropy * 10) + (len(agg.unique_qnames) / agg.total * 50)
