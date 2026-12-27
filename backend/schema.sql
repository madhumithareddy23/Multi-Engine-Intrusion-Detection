USE multi_engine_ids;


-- 1. ANALYSIS RUNS

CREATE TABLE IF NOT EXISTS analysis_runs (

    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,

    fingerprint CHAR(64) NOT NULL UNIQUE,

    imported_at DATETIME(6) NOT NULL,

    summary_json JSON NOT NULL

) ENGINE=InnoDB;


-- 2. PERFORMANCE EVALUATION METRICS

CREATE TABLE IF NOT EXISTS evaluation_metrics (

    run_id BIGINT UNSIGNED NOT NULL,

    system_name VARCHAR(100) NOT NULL,

    accuracy DOUBLE NOT NULL,

    precision_value DOUBLE NOT NULL,

    recall_value DOUBLE NOT NULL,

    f1_score DOUBLE NOT NULL,

    false_positive_rate DOUBLE NOT NULL,

    tp INT UNSIGNED NOT NULL,

    fp INT UNSIGNED NOT NULL,

    fn INT UNSIGNED NOT NULL,

    tn INT UNSIGNED NOT NULL,

    alert_count INT UNSIGNED NOT NULL,

    detected_flows INT UNSIGNED NOT NULL,

    PRIMARY KEY (run_id, system_name),

    FOREIGN KEY (run_id)
        REFERENCES analysis_runs(id)
        ON DELETE CASCADE

) ENGINE=InnoDB;


-- 3. CATEGORY STATISTICS

CREATE TABLE IF NOT EXISTS category_statistics (

    run_id BIGINT UNSIGNED NOT NULL,

    category VARCHAR(100) NOT NULL,

    total_flows INT UNSIGNED NOT NULL,

    baseline_detected INT UNSIGNED NOT NULL,

    proposed_detected INT UNSIGNED NOT NULL,

    flagged_percentage DOUBLE NOT NULL,

    PRIMARY KEY (run_id, category),

    FOREIGN KEY (run_id)
        REFERENCES analysis_runs(id)
        ON DELETE CASCADE

) ENGINE=InnoDB;


-- 4. ALERT RECORDS

CREATE TABLE IF NOT EXISTS alert_records (

    run_id BIGINT UNSIGNED NOT NULL,

    stage ENUM(
        'raw',
        'correlated',
        'prioritized'
    ) NOT NULL,

    sequence_no INT UNSIGNED NOT NULL,

    flow_id VARCHAR(200) NOT NULL,

    destination_port SMALLINT UNSIGNED NOT NULL,

    severity DOUBLE NOT NULL,

    payload_json JSON NOT NULL,

    PRIMARY KEY (run_id, stage, sequence_no),

    FOREIGN KEY (run_id)
        REFERENCES analysis_runs(id)
        ON DELETE CASCADE,

    INDEX idx_flow (run_id, stage, flow_id),

    INDEX idx_port (run_id, destination_port)

) ENGINE=InnoDB;


SHOW TABLES;

-- 5. CUSTOM ALERT TRIAGE RULES

CREATE TABLE IF NOT EXISTS custom_rules (

    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,

    name VARCHAR(100) NOT NULL,

    destination_port SMALLINT UNSIGNED NULL,

    min_severity DOUBLE NOT NULL,

    min_engines TINYINT UNSIGNED NOT NULL,

    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    created_at DATETIME(6) NOT NULL,

    updated_at DATETIME(6) NOT NULL,

    CHECK (min_severity BETWEEN 1 AND 4),

    CHECK (min_engines BETWEEN 1 AND 3),

    CHECK (enabled IN (0, 1))

) ENGINE=InnoDB;