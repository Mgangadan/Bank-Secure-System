(() => {
  const dataElement = document.getElementById("report-chart-data");
  if (!dataElement || typeof Chart === "undefined") return;

  const data = JSON.parse(dataElement.textContent);
  const colors = {
    navy: "#214462",
    blue: "#5c9bc4",
    lightBlue: "#b7d8ec",
    green: "#4b9b70",
    orange: "#dc9a3e",
    red: "#cf5961",
    grey: "#a9b5bf",
  };
  const money = (value) => `KSh ${Number(value || 0).toLocaleString(undefined, {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  })}`;
  const baseOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { position: "bottom", labels: { usePointStyle: true, boxWidth: 7 } },
      tooltip: {
        callbacks: { label: (context) => `${context.dataset.label}: ${money(context.parsed.y)}` },
      },
    },
    scales: {
      x: { grid: { display: false }, ticks: { maxTicksLimit: 9 } },
      y: { beginAtZero: true, grid: { color: "#edf1f4" } },
    },
  };
  const create = (id, type, labels, datasets, options = baseOptions) => {
    const canvas = document.getElementById(id);
    if (canvas) new Chart(canvas, { type, data: { labels, datasets }, options });
  };
  const amountDataset = (label, values, color) => ({
    label,
    data: values,
    backgroundColor: color,
    borderColor: color,
    borderWidth: 2,
    borderRadius: 4,
    tension: 0.3,
    fill: false,
  });

  create(
    "deposit-withdrawal-chart",
    "bar",
    data.labels,
    [
      amountDataset("Deposits", data.deposits, colors.green),
      amountDataset("Withdrawals", data.withdrawals, colors.red),
    ],
  );
  create(
    "activity-chart",
    "line",
    data.labels,
    [
      amountDataset("Deposits", data.deposits, colors.green),
      amountDataset("Withdrawals", data.withdrawals, colors.red),
      amountDataset("Transfers", data.transfers, colors.blue),
    ],
  );
  create(
    "type-chart",
    "doughnut",
    data.type_labels,
    [{
      label: "Transactions",
      data: data.type_counts,
      backgroundColor: [colors.green, colors.red, colors.blue, colors.orange],
      borderColor: "#fff",
      borderWidth: 3,
    }],
    {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { position: "bottom" } },
    },
  );
  create(
    "monthly-chart",
    "bar",
    data.months,
    [
      amountDataset("Deposits", data.monthly_deposits, colors.green),
      amountDataset("Withdrawals", data.monthly_withdrawals, colors.red),
      amountDataset("Recorded fees", data.monthly_fees, colors.orange),
    ],
    { ...baseOptions, scales: { ...baseOptions.scales, x: { ...baseOptions.scales.x, stacked: false } } },
  );
  create(
    "fraud-chart",
    "line",
    data.labels,
    [
      amountDataset("High risk", data.fraud_high, colors.red),
      amountDataset("Medium risk", data.fraud_medium, colors.orange),
      amountDataset("Low risk", data.fraud_low, colors.blue),
    ],
    {
      ...baseOptions,
      plugins: {
        ...baseOptions.plugins,
        tooltip: { callbacks: { label: (context) => `${context.dataset.label}: ${context.parsed.y} alert(s)` } },
      },
    },
  );
  create(
    "fees-chart",
    "line",
    data.labels,
    [
      amountDataset("Recorded fees", data.fees, colors.orange),
      amountDataset("Withdrawals + fee deductions", data.deductions, colors.navy),
    ],
  );
})();
