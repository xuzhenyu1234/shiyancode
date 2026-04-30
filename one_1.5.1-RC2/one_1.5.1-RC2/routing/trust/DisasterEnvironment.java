package routing.trust;

import java.util.Random;

/**
 * Environment model for two disaster regions with time-varying link outage
 * probability.
 * <p>
 * Each link uses:
 * <pre>
 * Pint(t) = base + amp * sin(omega * t + phase_ij) + noise
 * </pre>
 * where {@code noise} is sampled uniformly from {@code [-eta, eta]} and the
 * final result is clamped to {@code [0, 1]}.
 * <p>
 * The phase is link-specific so different links behave differently, while the
 * same link queried at the same time remains reproducible.
 */
public class DisasterEnvironment {
	/** Region identifier for the moderate disaster area. */
	public static final String REGION_R1 = "R1";
	/** Region identifier for the severe disaster area. */
	public static final String REGION_R2 = "R2";

	/** Moderate disaster area: lower baseline outage and fluctuation. */
	private static final RegionProfile PROFILE_R1 =
			new RegionProfile(0.25, 0.10);
	/** Severe disaster area: higher baseline outage and fluctuation. */
	private static final RegionProfile PROFILE_R2 =
			new RegionProfile(0.40, 0.15);

	private final double omega;
	private final double eta;
	private final long seed;

	/**
	 * Creates the environment model.
	 *
	 * @param omega angular frequency of the sinusoidal outage component
	 * @param eta half-width of the uniform noise interval [-eta, eta]
	 */
	public DisasterEnvironment(double omega, double eta) {
		this(omega, eta, 20260430L);
	}

	/**
	 * Creates the environment model with an explicit deterministic seed.
	 *
	 * @param omega angular frequency of the sinusoidal outage component
	 * @param eta half-width of the uniform noise interval [-eta, eta]
	 * @param seed seed used to make link phase and noise reproducible
	 */
	public DisasterEnvironment(double omega, double eta, long seed) {
		this.omega = omega;
		this.eta = Math.max(0.0, eta);
		this.seed = seed;
	}

	/**
	 * Returns the outage probability for a link at time {@code t} in a given
	 * disaster region.
	 * <p>
	 * Each link obtains a deterministic phase based on the node identifiers and
	 * a deterministic noise term based on the link and queried time. This makes
	 * the same link reproducible at the same time while still varying across
	 * links and time.
	 *
	 * @param fromId source node identifier
	 * @param toId destination node identifier
	 * @param time current simulation time
	 * @param region region identifier, expected values are {@code R1} or
	 *        {@code R2}
	 * @return outage probability Pint(t) in [0, 1]
	 */
	public double getOutageProbability(int fromId, int toId, double time,
			String region) {
		RegionProfile profile = getProfile(region);
		double phase = getLinkPhase(fromId, toId);
		double noise = getDeterministicNoise(fromId, toId, time);
		double probability = profile.base +
				profile.amplitude * Math.sin(this.omega * time + phase) +
				noise;

		return clamp01(probability);
	}

	/**
	 * Returns the deterministic phase for a link. The phase is symmetric with
	 * respect to link direction so the link (i,j) and (j,i) share the same
	 * environmental phase.
	 *
	 * @param fromId source node identifier
	 * @param toId destination node identifier
	 * @return phase in [0, 2*pi)
	 */
	private double getLinkPhase(int fromId, int toId) {
		long min = Math.min(fromId, toId);
		long max = Math.max(fromId, toId);
		long mixed = mix(seed ^ (min * 73856093L) ^ (max * 19349663L));
		double unit = toUnitInterval(mixed);
		return unit * Math.PI * 2.0;
	}

	/**
	 * Returns deterministic uniform noise in [-eta, eta] for a link and time.
	 *
	 * @param fromId source node identifier
	 * @param toId destination node identifier
	 * @param time current simulation time
	 * @return deterministic noise sample
	 */
	private double getDeterministicNoise(int fromId, int toId, double time) {
		long min = Math.min(fromId, toId);
		long max = Math.max(fromId, toId);
		long timeBits = Double.doubleToLongBits(time);
		long mixed = mix(seed ^ 0x9E3779B97F4A7C15L ^
				(min * 83492791L) ^ (max * 2654435761L) ^ timeBits);
		double unit = toUnitInterval(mixed);
		return (unit * 2.0 - 1.0) * this.eta;
	}

	/**
	 * Returns the region profile for a region name.
	 *
	 * @param region region identifier
	 * @return matching region profile
	 */
	private RegionProfile getProfile(String region) {
		if (REGION_R2.equalsIgnoreCase(region)) {
			return PROFILE_R2;
		}
		return PROFILE_R1;
	}

	/**
	 * Mixes the input bits to produce stable pseudo-randomness.
	 *
	 * @param value input bits
	 * @return mixed bits
	 */
	private static long mix(long value) {
		long z = value + 0x9E3779B97F4A7C15L;
		z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
		z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
		return z ^ (z >>> 31);
	}

	/**
	 * Maps mixed bits to a stable unit-interval value.
	 *
	 * @param mixed mixed bits
	 * @return value in [0, 1)
	 */
	private static double toUnitInterval(long mixed) {
		Random random = new Random(mixed);
		return random.nextDouble();
	}

	/**
	 * Clamps the outage probability to [0, 1].
	 *
	 * @param value raw outage probability
	 * @return clamped outage probability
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
	 * Immutable region parameter bundle.
	 */
	private static final class RegionProfile {
		private final double base;
		private final double amplitude;

		private RegionProfile(double base, double amplitude) {
			this.base = base;
			this.amplitude = amplitude;
		}
	}
}
