package routing.trust;

/**
 * Utility methods for initializing and updating local trust values.
 * <p>
 * The formulas here are intentionally lightweight and self-contained so they
 * can be replaced later with paper-specific equations without affecting the
 * surrounding router code.
 */
public final class TrustManager {
	/** Neutral trust anchor used by time decay. */
	private static final double NEUTRAL_TRUST = 0.5;

	private TrustManager() {
		/* utility class */
	}

	/**
	 * Builds an initial trust vector from success/failure evidence and
	 * interaction quality.
	 * <p>
	 * Formula:
	 * <pre>
	 * T = (s + 1) / (s + f + 2)
	 * D = (f + 1) / (s + f + 2)
	 * C = 1 / (s + f + 1)
	 * E = rhoE * Pint
	 *
	 * T_tilde = T * (1 - E)
	 * D_tilde = D * (1 - E)
	 *
	 * Z = T_tilde + D_tilde + C + E
	 *
	 * T = T_tilde / Z
	 * D = D_tilde / Z
	 * C = C / Z
	 * E = E / Z
	 * </pre>
	 * The implementation guards against invalid inputs and guarantees the
	 * returned vector sums to 1.
	 *
	 * @param s number of successful interactions
	 * @param f number of failed interactions
	 * @param pint interaction quality or intensity in [0, 1]
	 * @param rhoE environmental weighting factor
	 * @return initialized trust vector
	 */
	public static TrustVector initialTrust(double s, double f,
			double pint, double rhoE) {
		double safeS = Math.max(0.0, s);
		double safeF = Math.max(0.0, f);
		double interaction = clamp01(pint);
		double envWeight = Math.max(0.0, rhoE);
		double denominatorTD = safeS + safeF + 2.0;
		double denominatorC = safeS + safeF + 1.0;
		double t;
		double d;
		double c;
		double e;
		double tTilde;
		double dTilde;
		double z;

		// Smoothing terms in the formula already prevent zero denominators,
		// but we still keep an explicit fallback for robustness.
		if (denominatorTD <= 0.0) {
			t = NEUTRAL_TRUST;
			d = NEUTRAL_TRUST;
		}
		else {
			t = (safeS + 1.0) / denominatorTD;
			d = (safeF + 1.0) / denominatorTD;
		}

		if (denominatorC <= 0.0) {
			c = 0.0;
		}
		else {
			c = 1.0 / denominatorC;
		}

		e = clamp01(envWeight * interaction);
		tTilde = t * (1.0 - e);
		dTilde = d * (1.0 - e);
		z = tTilde + dTilde + c + e;

		if (z <= 0.0 || Double.isNaN(z) || Double.isInfinite(z)) {
			return new TrustVector(0.25, 0.25, 0.25, 0.25);
		}

		return normalizeToUnitSum(
				tTilde / z,
				e / z,
				c / z,
				dTilde / z);
	}

	/**
	 * Applies time decay using the experiment formula:
	 * <pre>
	 * Delta_t = tCurrent - tLast
	 * lambda = exp(-delta * Delta_t * (1 + kappa * E))
	 *
	 * if T >= D:
	 *   T' = lambda * T
	 *   C' = C + (1 - lambda) * T
	 *   D, E unchanged
	 *
	 * if D > T:
	 *   D' = lambda * D
	 *   C' = C + (1 - lambda) * D
	 *   T, E unchanged
	 * </pre>
	 * The total sum is preserved by construction.
	 *
	 * @param trust original trust vector
	 * @param tCurrent current simulation time
	 * @param tLast last interaction time
	 * @param delta decay coefficient
	 * @param kappa environmental sensitivity
	 * @return decayed trust vector
	 */
	public static TrustVector timeDecay(TrustVector trust, double tCurrent,
			double tLast, double delta, double kappa) {
		TrustVector safeTrust = ensureTrust(trust).copy();
		double elapsed = Math.max(0.0, tCurrent - tLast);
		double safeDelta = Math.max(0.0, delta);
		double safeKappa = Math.max(0.0, kappa);
		double lambda = Math.exp(-safeDelta * elapsed *
				(1.0 + safeKappa * clamp01(safeTrust.E)));
		double originalT = safeTrust.T;
		double originalD = safeTrust.D;

		lambda = clamp01(lambda);

		if (originalT >= originalD) {
			safeTrust.T = lambda * originalT;
			safeTrust.C = safeTrust.C + (1.0 - lambda) * originalT;
		}
		else {
			safeTrust.D = lambda * originalD;
			safeTrust.C = safeTrust.C + (1.0 - lambda) * originalD;
		}

		return preserveUnitSum(safeTrust);
	}

	/**
	 * Encounter-aware trust revision using the experiment formula:
	 * <pre>
	 * D' = (1 - Pint) * D
	 * E' = E + Pint * D
	 * T, C unchanged
	 * </pre>
	 * This update preserves the total sum directly and therefore does not
	 * apply any extra normalization.
	 *
	 * @param trust current trust vector
	 * @param pint interaction quality or intensity in [0, 1]
	 * @return updated trust vector
	 */
	public static TrustVector EATR(TrustVector trust, double pint) {
		TrustVector updated = ensureTrust(trust).copy();
		double interaction = clamp01(pint);
		double originalD = updated.D;

		updated.D = (1.0 - interaction) * originalD;
		updated.E = updated.E + interaction * originalD;

		return preserveUnitSum(updated);
	}

	/**
	 * Computes a scalar local trust value from the four-tuple.
	 * <p>
	 * T uses the remaining weight after C/E/D are assigned. If the provided
	 * C/E/D weights sum to more than 1, they are normalized and T receives
	 * zero weight.
	 *
	 * @param trust trust vector
	 * @param aC weight of communication trust
	 * @param aE weight of environmental trust
	 * @param aD weight of data trust
	 * @return scalar local trust value in [0, 1]
	 */
	public static double localTrustValue(TrustVector trust, double aC,
			double aE, double aD) {
		TrustVector safeTrust = ensureTrust(trust);
		double wC = Math.max(0.0, aC);
		double wE = Math.max(0.0, aE);
		double wD = Math.max(0.0, aD);
		double sum = wC + wE + wD;
		double wT;

		if (sum <= 1.0) {
			wT = 1.0 - sum;
		}
		else {
			wT = 0.0;
			wC /= sum;
			wE /= sum;
			wD /= sum;
		}

		double value = wT * safeTrust.T +
				wE * safeTrust.E +
				wC * safeTrust.C +
				wD * safeTrust.D;

		return clamp01(value);
	}

	/**
	 * Simple self-test for the initial trust formula.
	 * <p>
	 * This method throws an IllegalStateException if the implementation does
	 * not preserve the expected values or if the result no longer sums to 1.
	 */
	public static void selfTestInitialTrust() {
		TrustVector trust = initialTrust(3.0, 1.0, 0.5, 0.2);
		double expectedT = 0.5;
		double expectedD = 0.25;
		double expectedC = 0.16666666666666666;
		double expectedE = 0.08333333333333333;
		double eps = 1.0e-9;

		assertClose(trust.T, expectedT, eps, "T");
		assertClose(trust.D, expectedD, eps, "D");
		assertClose(trust.C, expectedC, eps, "C");
		assertClose(trust.E, expectedE, eps, "E");
		assertClose(trust.sum(), 1.0, eps, "sum");
	}

	/**
	 * Simple test sample for timeDecay. Prints the sums before and after the
	 * update and verifies that the total remains 1.
	 */
	public static void selfTestTimeDecay() {
		TrustVector before = new TrustVector(0.5, 0.1, 0.2, 0.2);
		TrustVector after = timeDecay(before, 10.0, 4.0, 0.3, 0.5);
		double eps = 1.0e-9;

		System.out.println("timeDecay before sum=" + before.sum());
		System.out.println("timeDecay after  sum=" + after.sum());
		assertClose(after.sum(), 1.0, eps, "timeDecay sum");
	}

	/**
	 * Simple test sample for EATR. Prints the sums before and after the update
	 * and verifies that the total remains 1.
	 */
	public static void selfTestEATR() {
		TrustVector before = new TrustVector(0.4, 0.2, 0.1, 0.3);
		TrustVector after = EATR(before, 0.25);
		double eps = 1.0e-9;

		System.out.println("EATR before sum=" + before.sum());
		System.out.println("EATR after  sum=" + after.sum());
		assertClose(after.sum(), 1.0, eps, "EATR sum");
	}

	/**
	 * Returns a valid trust vector instance for calculations.
	 *
	 * @param trust input trust vector
	 * @return original trust vector or a neutral default one
	 */
	private static TrustVector ensureTrust(TrustVector trust) {
		if (trust == null) {
			return new TrustVector(NEUTRAL_TRUST, NEUTRAL_TRUST,
					NEUTRAL_TRUST, NEUTRAL_TRUST);
		}
		return trust.normalize();
	}

	/**
	 * Clamps a scalar value to [0, 1].
	 *
	 * @param value value to clamp
	 * @return normalized value
	 */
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

	/**
	 * Builds a trust vector and adjusts the last component so the total is
	 * exactly 1 after floating-point rounding.
	 *
	 * @param t direct trust
	 * @param e environmental trust
	 * @param c communication trust
	 * @param d data/distrust component
	 * @return normalized trust vector whose components sum to 1
	 */
	private static TrustVector normalizeToUnitSum(double t, double e,
			double c, double d) {
		double safeT = Math.max(0.0, t);
		double safeE = Math.max(0.0, e);
		double safeC = Math.max(0.0, c);
		double safeD = Math.max(0.0, d);
		double sum = safeT + safeE + safeC + safeD;
		TrustVector trust;

		if (sum <= 0.0 || Double.isNaN(sum) || Double.isInfinite(sum)) {
			return new TrustVector(0.25, 0.25, 0.25, 0.25);
		}

		trust = new TrustVector(safeT / sum, safeE / sum, safeC / sum,
				safeD / sum);
		trust.D = 1.0 - (trust.T + trust.E + trust.C);
		return trust.normalize();
	}

	/**
	 * Verifies that two doubles are close enough for a lightweight unit test.
	 *
	 * @param actual actual value
	 * @param expected expected value
	 * @param eps tolerance
	 * @param label field name for error reporting
	 */
	private static void assertClose(double actual, double expected,
			double eps, String label) {
		if (Math.abs(actual - expected) > eps) {
			throw new IllegalStateException(label + " mismatch: expected " +
					expected + " but was " + actual);
		}
	}

	/**
	 * Preserves the unit-sum invariant after a formula-based update by fixing
	 * only small floating-point drift.
	 *
	 * @param trust updated trust vector
	 * @return trust vector with sum corrected to 1
	 */
	private static TrustVector preserveUnitSum(TrustVector trust) {
		double sum = trust.sum();

		if (sum <= 0.0 || Double.isNaN(sum) || Double.isInfinite(sum)) {
			return new TrustVector(0.25, 0.25, 0.25, 0.25);
		}

		trust.D += 1.0 - sum;
		return trust.normalize();
	}
}
