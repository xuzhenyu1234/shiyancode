package routing.trust;

import java.util.List;

/**
 * Event-truth management based on trust-weighted report consistency.
 * <p>
 * Each event report {@code r_j^k} is binary: 1 means the event is reported as
 * happened, 0 means the event is reported as not happened.
 */
public final class EventManager {
	/** Consensus state: event happened. */
	public static final int EVENT_HAPPENED = 1;
	/** Consensus state: event did not happen. */
	public static final int EVENT_NOT_HAPPENED = 0;
	/** Consensus state: uncertain. */
	public static final int EVENT_UNCERTAIN = -1;

	private EventManager() {
		/* utility class */
	}

	/**
	 * Computes the trust-weighted consensus probability:
	 * <pre>
	 * P = sum(T_il * r_l) / sum(T_il)
	 * </pre>
	 *
	 * @param trustWeights scalar trust weights {@code T_il} for neighbors
	 * @param reports binary neighbor reports in {0,1}
	 * @return weighted consensus probability P in [0,1]
	 */
	public static double consensusProbability(List<Double> trustWeights,
			List<Integer> reports) {
		validateInputs(trustWeights, reports);

		double numerator = 0.0;
		double denominator = 0.0;

		for (int i = 0; i < trustWeights.size(); i++) {
			double weight = sanitizeWeight(trustWeights.get(i));
			int report = sanitizeReport(reports.get(i));

			numerator += weight * report;
			denominator += weight;
		}

		if (denominator <= 0.0) {
			return 0.5;
		}

		return clamp01(numerator / denominator);
	}

	/**
	 * Resolves the event state from the consensus probability using the
	 * high/low thresholds.
	 *
	 * @param probability consensus probability P
	 * @param thetaH high threshold
	 * @param thetaL low threshold
	 * @return {@link #EVENT_HAPPENED}, {@link #EVENT_NOT_HAPPENED}, or
	 *         {@link #EVENT_UNCERTAIN}
	 */
	public static int resolveConsensus(double probability, double thetaH,
			double thetaL) {
		double p = clamp01(probability);
		double high = clamp01(thetaH);
		double low = clamp01(thetaL);

		if (high < low) {
			double tmp = high;
			high = low;
			low = tmp;
		}

		if (p >= high) {
			return EVENT_HAPPENED;
		}
		if (p <= low) {
			return EVENT_NOT_HAPPENED;
		}
		return EVENT_UNCERTAIN;
	}

	/**
	 * Judges one node's report against the trust-weighted consensus.
	 *
	 * @param report node j's event report in {0,1}
	 * @param probability consensus probability P
	 * @param thetaH high threshold
	 * @param thetaL low threshold
	 * @return event judgement for node j
	 */
	public static EventJudgement judgeReport(int report, double probability,
			double thetaH, double thetaL) {
		int safeReport = sanitizeReport(report);
		int consensus = resolveConsensus(probability, thetaH, thetaL);

		if (consensus == EVENT_UNCERTAIN) {
			return EventJudgement.UNCERTAIN;
		}
		if (safeReport == consensus) {
			return EventJudgement.TRUTHFUL;
		}
		return EventJudgement.FALSE_REPORTING;
	}

	/**
	 * Updates a trust vector using the event-consistency rules.
	 * <pre>
	 * TRUTHFUL:
	 *   T' = T + alpha * C
	 *   C' = (1 - alpha) * C
	 *
	 * FALSE_REPORTING:
	 *   D' = D + beta * C
	 *   C' = (1 - beta) * C
	 *
	 * UNCERTAIN:
	 *   C' = C + gamma * (T + D)
	 *   T' = (1 - gamma) * T
	 *   D' = (1 - gamma) * D
	 *
	 * E remains unchanged.
	 * </pre>
	 *
	 * @param trust original trust vector
	 * @param judgement event judgement
	 * @param alpha truthful update coefficient
	 * @param beta false-reporting update coefficient
	 * @param gamma uncertain update coefficient
	 * @return updated trust vector with sum preserved at 1
	 */
	public static TrustVector updateTrust(TrustVector trust,
			EventJudgement judgement, double alpha, double beta, double gamma) {
		TrustVector updated = ensureTrust(trust).copy();
		double safeAlpha = clamp01(alpha);
		double safeBeta = clamp01(beta);
		double safeGamma = clamp01(gamma);
		double originalT = updated.T;
		double originalC = updated.C;
		double originalD = updated.D;

		switch (judgement) {
		case TRUTHFUL:
			updated.T = originalT + safeAlpha * originalC;
			updated.C = (1.0 - safeAlpha) * originalC;
			break;
		case FALSE_REPORTING:
			updated.D = originalD + safeBeta * originalC;
			updated.C = (1.0 - safeBeta) * originalC;
			break;
		case UNCERTAIN:
			updated.C = originalC + safeGamma * (originalT + originalD);
			updated.T = (1.0 - safeGamma) * originalT;
			updated.D = (1.0 - safeGamma) * originalD;
			break;
		default:
			throw new IllegalArgumentException("Unknown judgement: " + judgement);
		}

		return preserveUnitSum(updated);
	}

	/**
	 * Example required by the experiment design:
	 * node j reports "not happened" but the majority of trusted neighbors
	 * report "happened", so j is judged as FALSE_REPORTING.
	 * <p>
	 * The method prints the consensus probability, the judgement, and the
	 * trust sums before and after update.
	 */
	public static void falseReportingExample() {
		List<Double> weights = java.util.Arrays.asList(0.90, 0.80, 0.75, 0.20);
		List<Integer> reports = java.util.Arrays.asList(1, 1, 1, 0);
		int jReport = 0;
		double thetaH = 0.70;
		double thetaL = 0.30;
		TrustVector before = new TrustVector(0.30, 0.10, 0.40, 0.20);
		double probability = consensusProbability(weights, reports);
		EventJudgement judgement = judgeReport(jReport, probability,
				thetaH, thetaL);
		TrustVector after = updateTrust(before, judgement, 0.30, 0.50, 0.20);

		System.out.println("Consensus probability P=" + probability);
		System.out.println("Node j report=" + jReport);
		System.out.println("Judgement=" + judgement);
		System.out.println("Before sum=" + before.sum());
		System.out.println("After sum=" + after.sum());

		if (judgement != EventJudgement.FALSE_REPORTING) {
			throw new IllegalStateException("Expected FALSE_REPORTING but got "
					+ judgement);
		}
		if (Math.abs(after.sum() - 1.0) > 1.0e-9) {
			throw new IllegalStateException("Updated trust sum is not 1.0");
		}
	}

	private static void validateInputs(List<Double> trustWeights,
			List<Integer> reports) {
		if (trustWeights == null || reports == null) {
			throw new IllegalArgumentException("Inputs must not be null");
		}
		if (trustWeights.size() != reports.size()) {
			throw new IllegalArgumentException(
					"Trust weights and reports must have the same size");
		}
		if (trustWeights.isEmpty()) {
			throw new IllegalArgumentException("Inputs must not be empty");
		}
	}

	private static TrustVector ensureTrust(TrustVector trust) {
		if (trust == null) {
			return new TrustVector(0.25, 0.25, 0.25, 0.25);
		}
		return trust.normalize();
	}

	private static double sanitizeWeight(Double weight) {
		if (weight == null || Double.isNaN(weight) || Double.isInfinite(weight)) {
			return 0.0;
		}
		return Math.max(0.0, weight);
	}

	private static int sanitizeReport(Integer report) {
		if (report == null) {
			return 0;
		}
		return report.intValue() == 0 ? 0 : 1;
	}

	private static double clamp01(double value) {
		if (Double.isNaN(value) || Double.isInfinite(value)) {
			return 0.0;
		}
		if (value < 0.0) {
			return 0.0;
		}
		if (value > 1.0) {
			return 1.0;
		}
		return value;
	}

	private static TrustVector preserveUnitSum(TrustVector trust) {
		double sum = trust.sum();

		if (sum <= 0.0 || Double.isNaN(sum) || Double.isInfinite(sum)) {
			return new TrustVector(0.25, 0.25, 0.25, 0.25);
		}

		trust.D += 1.0 - sum;
		return trust.normalize();
	}
}
