package routing.trust;

/**
 * Four-tuple trust vector that stores the current trust state.
 * <p>
 * T, E, C and D are kept in the normalized range [0, 1] so they can be
 * combined directly by higher-level trust logic.
 */
public class TrustVector {
	/** Direct trust component. */
	public double T;
	/** Environmental trust component. */
	public double E;
	/** Communication trust component. */
	public double C;
	/** Data trust component. */
	public double D;

	/**
	 * Creates a new trust vector and normalizes all fields immediately.
	 *
	 * @param t direct trust component
	 * @param e environmental trust component
	 * @param c communication trust component
	 * @param d data trust component
	 */
	public TrustVector(double t, double e, double c, double d) {
		this.T = t;
		this.E = e;
		this.C = c;
		this.D = d;
		normalize();
	}

	/**
	 * Ensures every component stays in the normalized range [0, 1].
	 * NaN and infinite values are mapped to 0.
	 *
	 * @return this vector after normalization
	 */
	public TrustVector normalize() {
		this.T = clamp01(this.T);
		this.E = clamp01(this.E);
		this.C = clamp01(this.C);
		this.D = clamp01(this.D);
		return this;
	}

	/**
	 * Returns the sum of the four trust components.
	 *
	 * @return T + E + C + D
	 */
	public double sum() {
		return this.T + this.E + this.C + this.D;
	}

	/**
	 * Creates an independent copy of this trust vector.
	 *
	 * @return copied trust vector
	 */
	public TrustVector copy() {
		return new TrustVector(this.T, this.E, this.C, this.D);
	}

	@Override
	public String toString() {
		return String.format(
			"TrustVector{T=%.4f, E=%.4f, C=%.4f, D=%.4f}",
			this.T, this.E, this.C, this.D);
	}

	/**
	 * Clamps a scalar trust component to the normalized range [0, 1].
	 *
	 * @param value value to clamp
	 * @return normalized value
	 */
	private double clamp01(double value) {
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
}
