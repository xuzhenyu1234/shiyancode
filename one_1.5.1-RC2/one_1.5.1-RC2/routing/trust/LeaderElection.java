package routing.trust;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Leader election based on global trust, stability, communication quality,
 * cross-domain penalty, and switch hysteresis.
 * <p>
 * Candidate set:
 * <pre>
 * T_global >= tauT
 * </pre>
 * Score:
 * <pre>
 * Score = alpha * T_global + beta * S_stab + gamma * Q_i
 * </pre>
 * Cross-domain penalty:
 * <pre>
 * if cross-domain: Score = Score * xi, xi < 1
 * </pre>
 * Anti-flapping:
 * <pre>
 * switch only if Score_new > Score_current + deltaSwitch
 * </pre>
 */
public class LeaderElection {
	private final double tauT;
	private final double alpha;
	private final double beta;
	private final double gamma;
	private final double xi;
	private final double deltaSwitch;

	/**
	 * Creates a leader election policy.
	 *
	 * @param tauT minimum global trust threshold for candidates
	 * @param alpha weight of global trust
	 * @param beta weight of stability
	 * @param gamma weight of communication quality
	 * @param xi cross-domain penalty multiplier, expected to be less than 1
	 * @param deltaSwitch hysteresis threshold for leader switching
	 */
	public LeaderElection(double tauT, double alpha, double beta,
			double gamma, double xi, double deltaSwitch) {
		this.tauT = clamp01(tauT);
		this.alpha = Math.max(0.0, alpha);
		this.beta = Math.max(0.0, beta);
		this.gamma = Math.max(0.0, gamma);
		this.xi = clamp01(xi);
		this.deltaSwitch = Math.max(0.0, deltaSwitch);
	}

	/**
	 * Runs leader election and returns the selected leader, whether the leader
	 * changed, and the score map for all candidate nodes that passed tauT.
	 *
	 * @param nodeMetrics map from node id to leader-election features
	 * @param currentLeaderId current leader id, or -1 if none exists yet
	 * @return election result
	 */
	public ElectionResult elect(Map<Integer, NodeMetrics> nodeMetrics,
			int currentLeaderId) {
		if (nodeMetrics == null || nodeMetrics.isEmpty()) {
			return new ElectionResult(currentLeaderId, false,
					Collections.<Integer, Double>emptyMap());
		}

		Map<Integer, Double> scoreMap = new LinkedHashMap<Integer, Double>();
		int bestLeaderId = -1;
		double bestScore = Double.NEGATIVE_INFINITY;
		double currentScore = Double.NEGATIVE_INFINITY;

		for (Map.Entry<Integer, NodeMetrics> entry : nodeMetrics.entrySet()) {
			int nodeId = entry.getKey().intValue();
			NodeMetrics metrics = entry.getValue();
			double score;

			if (metrics == null || !metrics.eligibleForLeader ||
					clamp01(metrics.globalTrust) < this.tauT) {
				continue;
			}

			score = computeScore(metrics);
			scoreMap.put(Integer.valueOf(nodeId), Double.valueOf(score));

			if (nodeId == currentLeaderId) {
				currentScore = score;
			}

			if (score > bestScore) {
				bestScore = score;
				bestLeaderId = nodeId;
			}
		}

		if (scoreMap.isEmpty()) {
			return new ElectionResult(currentLeaderId, false, scoreMap);
		}

		if (currentLeaderId < 0 || !scoreMap.containsKey(
				Integer.valueOf(currentLeaderId))) {
			return new ElectionResult(bestLeaderId, true, scoreMap);
		}

		if (bestLeaderId != currentLeaderId &&
				bestScore > currentScore + this.deltaSwitch) {
			return new ElectionResult(bestLeaderId, true, scoreMap);
		}

		return new ElectionResult(currentLeaderId, false, scoreMap);
	}

	/**
	 * Simple test sample for leader election.
	 */
	public static void selfTest() {
		LeaderElection election = new LeaderElection(0.60, 0.5, 0.3, 0.2,
				0.8, 0.05);
		Map<Integer, NodeMetrics> metrics =
				new LinkedHashMap<Integer, NodeMetrics>();
		ElectionResult result;

		metrics.put(Integer.valueOf(1),
				new NodeMetrics(0.70, 0.60, 0.70, false, true));
		metrics.put(Integer.valueOf(2),
				new NodeMetrics(0.82, 0.75, 0.72, true, true));
		metrics.put(Integer.valueOf(3),
				new NodeMetrics(0.80, 0.85, 0.88, false, true));
		metrics.put(Integer.valueOf(4),
				new NodeMetrics(0.40, 0.95, 0.95, false, false));

		result = election.elect(metrics, 1);

		System.out.println("selectedLeaderId=" + result.selectedLeaderId);
		System.out.println("leaderChanged=" + result.leaderChanged);
		for (Map.Entry<Integer, Double> entry : result.scoreMap.entrySet()) {
			System.out.println("node=" + entry.getKey() + ", score=" +
					entry.getValue());
		}

		if (result.selectedLeaderId != 3) {
			throw new IllegalStateException(
					"Expected node 3 to become leader");
		}
		if (!result.leaderChanged) {
			throw new IllegalStateException(
					"Expected leaderChanged to be true");
		}
	}

	/**
	 * Computes one node's election score.
	 *
	 * @param metrics node features
	 * @return election score
	 */
	private double computeScore(NodeMetrics metrics) {
		double score = this.alpha * clamp01(metrics.globalTrust) +
				this.beta * clamp01(metrics.stability) +
				this.gamma * clamp01(metrics.communicationQuality);

		if (metrics.crossDomain) {
			score *= this.xi;
		}

		return score;
	}

	/**
	 * Clamps a metric to [0,1].
	 *
	 * @param value raw metric
	 * @return clamped metric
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
	 * Input features for one candidate node.
	 */
	public static class NodeMetrics {
		public final double globalTrust;
		public final double stability;
		public final double communicationQuality;
		public final boolean crossDomain;
		public final boolean eligibleForLeader;

		/**
		 * Creates one candidate feature bundle.
		 *
		 * @param globalTrust T_global
		 * @param stability S_stab
		 * @param communicationQuality Q_i
		 * @param crossDomain whether the node is cross-domain
		 * @param eligibleForLeader whether the node may join leader election
		 */
		public NodeMetrics(double globalTrust, double stability,
				double communicationQuality, boolean crossDomain,
				boolean eligibleForLeader) {
			this.globalTrust = globalTrust;
			this.stability = stability;
			this.communicationQuality = communicationQuality;
			this.crossDomain = crossDomain;
			this.eligibleForLeader = eligibleForLeader;
		}
	}

	/**
	 * Leader-election output.
	 */
	public static class ElectionResult {
		public final int selectedLeaderId;
		public final boolean leaderChanged;
		public final Map<Integer, Double> scoreMap;

		/**
		 * Creates the election result.
		 *
		 * @param selectedLeaderId selected leader id
		 * @param leaderChanged whether leader switched
		 * @param scoreMap scores of all candidates that passed tauT
		 */
		public ElectionResult(int selectedLeaderId, boolean leaderChanged,
				Map<Integer, Double> scoreMap) {
			this.selectedLeaderId = selectedLeaderId;
			this.leaderChanged = leaderChanged;
			this.scoreMap = scoreMap;
		}
	}
}
