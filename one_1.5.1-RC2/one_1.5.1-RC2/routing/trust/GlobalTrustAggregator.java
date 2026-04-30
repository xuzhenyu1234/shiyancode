package routing.trust;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;

/**
 * Attention-based global trust aggregation for a target node j.
 * <p>
 * Each recommender i provides the feature vector:
 * <pre>
 * x_i(j) = [LT_i(j), R_i, Q_i, S_ij]
 * </pre>
 * and the aggregator computes:
 * <pre>
 * e_i = a^T * tanh(W * x_i + b)
 * alpha_i = softmax(e_i)
 * T_global(j) = sum(alpha_i * LT_i(j))
 * </pre>
 * <p>
 * The current implementation uses deterministic pseudo-random initialization
 * with a fixed seed so results are reproducible before any training phase is
 * introduced.
 */
public class GlobalTrustAggregator {
	/** Number of input features in x_i(j). */
	public static final int INPUT_DIM = 4;
	/** Hidden dimension for the attention scoring MLP. */
	public static final int HIDDEN_DIM = 4;
	/** Default seed for reproducible parameter initialization. */
	public static final long DEFAULT_SEED = 20260430L;

	private final double[][] W;
	private final double[] b;
	private final double[] a;

	/**
	 * Creates an aggregator with deterministic parameter initialization.
	 */
	public GlobalTrustAggregator() {
		this(DEFAULT_SEED);
	}

	/**
	 * Creates an aggregator with deterministic parameter initialization from
	 * the given seed.
	 *
	 * @param seed seed used to initialize W, a, and b
	 */
	public GlobalTrustAggregator(long seed) {
		Random random = new Random(seed);
		this.W = new double[HIDDEN_DIM][INPUT_DIM];
		this.b = new double[HIDDEN_DIM];
		this.a = new double[HIDDEN_DIM];

		initParameters(random);
	}

	/**
	 * Aggregates a set of local trust recommendations for target node j.
	 *
	 * @param inputs recommender inputs for the target node
	 * @return global trust result containing T_global and each alpha_i
	 */
	public AggregationResult aggregate(List<RecommendationInput> inputs) {
		if (inputs == null || inputs.isEmpty()) {
			return new AggregationResult(0.0,
					Collections.<AttentionWeight>emptyList());
		}

		List<Double> scores = new ArrayList<Double>(inputs.size());
		double[] alpha = new double[inputs.size()];
		double globalTrust = 0.0;
		double[] stableSoftmax = stableSoftmax(computeScores(inputs));
		List<AttentionWeight> weights =
				new ArrayList<AttentionWeight>(inputs.size());

		for (int i = 0; i < stableSoftmax.length; i++) {
			alpha[i] = stableSoftmax[i];
			globalTrust += alpha[i] * clamp01(inputs.get(i).localTrust);
			weights.add(new AttentionWeight(inputs.get(i).recommenderId,
					alpha[i]));
			scores.add(alpha[i]);
		}

		return new AggregationResult(clamp01(globalTrust), weights);
	}

	/**
	 * Simple example test that prints alpha for each recommender and the final
	 * global trust value.
	 */
	public static void selfTest() {
		GlobalTrustAggregator aggregator = new GlobalTrustAggregator();
		List<RecommendationInput> inputs =
				new ArrayList<RecommendationInput>();
		AggregationResult result;
		double alphaSum = 0.0;

		inputs.add(new RecommendationInput(1, 0.85, 0.90, 0.80, 0.70));
		inputs.add(new RecommendationInput(2, 0.30, 0.40, 0.60, 0.20));
		inputs.add(new RecommendationInput(3, 0.70, 0.75, 0.65, 0.90));

		result = aggregator.aggregate(inputs);

		System.out.println("Global trust = " + result.globalTrust);
		for (AttentionWeight weight : result.attentionWeights) {
			alphaSum += weight.alpha;
			System.out.println("recommender=" + weight.recommenderId +
					", alpha=" + weight.alpha);
		}
		System.out.println("alpha sum = " + alphaSum);

		if (Math.abs(alphaSum - 1.0) > 1.0e-9) {
			throw new IllegalStateException("Softmax weights do not sum to 1");
		}
	}

	/**
	 * Initializes parameters with small deterministic values.
	 *
	 * @param random deterministic random source
	 */
	private void initParameters(Random random) {
		for (int i = 0; i < HIDDEN_DIM; i++) {
			for (int j = 0; j < INPUT_DIM; j++) {
				this.W[i][j] = nextSmallWeight(random);
			}
			this.b[i] = nextSmallWeight(random);
			this.a[i] = nextSmallWeight(random);
		}
	}

	/**
	 * Computes unnormalized attention scores e_i.
	 *
	 * @param inputs recommender inputs
	 * @return score array
	 */
	private double[] computeScores(List<RecommendationInput> inputs) {
		double[] scores = new double[inputs.size()];

		for (int i = 0; i < inputs.size(); i++) {
			RecommendationInput input = inputs.get(i);
			double[] x = input.toFeatureVector();
			double[] hidden = new double[HIDDEN_DIM];

			for (int h = 0; h < HIDDEN_DIM; h++) {
				double linear = this.b[h];

				for (int d = 0; d < INPUT_DIM; d++) {
					linear += this.W[h][d] * x[d];
				}
				hidden[h] = Math.tanh(linear);
			}

			scores[i] = dot(this.a, hidden);
		}

		return scores;
	}

	/**
	 * Stable softmax implementation that subtracts the maximum score before
	 * exponentiation to avoid overflow.
	 *
	 * @param scores raw scores
	 * @return normalized softmax weights
	 */
	private double[] stableSoftmax(double[] scores) {
		double[] weights = new double[scores.length];
		double max = Double.NEGATIVE_INFINITY;
		double sumExp = 0.0;

		for (double score : scores) {
			if (score > max) {
				max = score;
			}
		}

		for (int i = 0; i < scores.length; i++) {
			weights[i] = Math.exp(scores[i] - max);
			sumExp += weights[i];
		}

		if (sumExp <= 0.0 || Double.isNaN(sumExp)
				|| Double.isInfinite(sumExp)) {
			double uniform = 1.0 / scores.length;
			for (int i = 0; i < scores.length; i++) {
				weights[i] = uniform;
			}
			return weights;
		}

		for (int i = 0; i < weights.length; i++) {
			weights[i] /= sumExp;
		}
		return weights;
	}

	/**
	 * Returns a small deterministic parameter value.
	 *
	 * @param random deterministic random source
	 * @return weight in a compact range around zero
	 */
	private double nextSmallWeight(Random random) {
		return (random.nextDouble() * 2.0 - 1.0) * 0.25;
	}

	/**
	 * Computes the dot product between two vectors.
	 *
	 * @param left left vector
	 * @param right right vector
	 * @return dot product
	 */
	private double dot(double[] left, double[] right) {
		double sum = 0.0;

		for (int i = 0; i < left.length; i++) {
			sum += left[i] * right[i];
		}
		return sum;
	}

	/**
	 * Clamps a trust-related scalar to [0,1].
	 *
	 * @param value raw value
	 * @return clamped value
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

	/**
	 * One recommender's local trust input and side features for target node j.
	 */
	public static class RecommendationInput {
		public final int recommenderId;
		public final double localTrust;
		public final double reliability;
		public final double quality;
		public final double similarity;

		/**
		 * Creates one recommender input x_i(j).
		 *
		 * @param recommenderId recommender node identifier
		 * @param localTrust LT_i(j)
		 * @param reliability R_i
		 * @param quality Q_i
		 * @param similarity S_ij
		 */
		public RecommendationInput(int recommenderId, double localTrust,
				double reliability, double quality, double similarity) {
			this.recommenderId = recommenderId;
			this.localTrust = localTrust;
			this.reliability = reliability;
			this.quality = quality;
			this.similarity = similarity;
		}

		/**
		 * Returns x_i(j) = [LT_i(j), R_i, Q_i, S_ij].
		 *
		 * @return feature vector
		 */
		public double[] toFeatureVector() {
			return new double[] {
				localTrust,
				reliability,
				quality,
				similarity
			};
		}
	}

	/**
	 * Attention output for one recommender.
	 */
	public static class AttentionWeight {
		public final int recommenderId;
		public final double alpha;

		/**
		 * Creates one attention weight record.
		 *
		 * @param recommenderId recommender node identifier
		 * @param alpha normalized attention weight
		 */
		public AttentionWeight(int recommenderId, double alpha) {
			this.recommenderId = recommenderId;
			this.alpha = alpha;
		}
	}

	/**
	 * Aggregation output containing the final global trust and all alpha_i.
	 */
	public static class AggregationResult {
		public final double globalTrust;
		public final List<AttentionWeight> attentionWeights;

		/**
		 * Creates the aggregation result.
		 *
		 * @param globalTrust aggregated T_global(j)
		 * @param attentionWeights attention weights alpha_i
		 */
		public AggregationResult(double globalTrust,
				List<AttentionWeight> attentionWeights) {
			this.globalTrust = globalTrust;
			this.attentionWeights = attentionWeights;
		}
	}
}
