package routing.trust;

/**
 * Judgement result for a node's event report when compared against the
 * trust-weighted neighborhood consensus.
 */
public enum EventJudgement {
	/** Report matches the resolved consensus. */
	TRUTHFUL,
	/** Report conflicts with the resolved consensus. */
	FALSE_REPORTING,
	/** Consensus itself is inconclusive. */
	UNCERTAIN
}
