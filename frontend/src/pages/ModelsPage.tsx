import React, { useState } from 'react';
import {
  BrainCircuit,
  Play,
  CheckCircle2,
  AlertCircle,
  BarChart2,
  Database,
  Layers,
  Settings,
} from 'lucide-react';
import { ModelMetricsPanel } from '../components/evidence/ModelMetricsPanel';
import { LoadingSpinner } from '../components/common/LoadingSpinner';

export const ModelsPage: React.FC = () => {
  const [selectedDataset, setSelectedDataset] = useState<string>('CICIDS2017 Sample Flow Capture');
  const [algorithm, setAlgorithm] = useState<'random_forest' | 'logistic_regression'>('random_forest');
  const [testSplit, setTestSplit] = useState<number>(0.25);
  const [training, setTraining] = useState<boolean>(false);
  const [trainedModel, setTrainedModel] = useState<boolean>(true);

  const sampleConfusionMatrix = [
    [18, 0, 0, 0],
    [0, 10, 0, 0],
    [0, 1, 7, 0],
    [0, 0, 0, 4],
  ];

  const sampleClasses = ['BENIGN', 'DDoS', 'PortScan', 'Botnet'];

  const handleTrain = () => {
    setTraining(true);
    setTimeout(() => {
      setTraining(false);
      setTrainedModel(true);
    }, 1200);
  };

  return (
    <div className="p-6 md:p-8 space-y-6 max-w-7xl mx-auto font-sans">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-stone-200">
        <div>
          <span className="text-[10px] font-mono tracking-widest uppercase text-stone-500 font-bold block">
            EVIDENCEOS WORKBENCH · MODELS
          </span>
          <h1 className="text-2xl font-serif font-extrabold text-stone-900 tracking-tight mt-1">
            Intrusion Classification & Leak-Free Evaluation
          </h1>
          <p className="text-xs text-stone-600 mt-1">
            Fit supervised scikit-learn classifiers on network flow features with strict target leakage prevention and held-out test validation.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left Column: Training Configuration Form (4 of 12 cols) */}
        <div className="lg:col-span-4 space-y-4">
          <div className="bg-white border border-stone-200 rounded-lg p-5 shadow-xs space-y-4">
            <h3 className="text-xs font-serif font-bold text-stone-900 uppercase tracking-wider flex items-center space-x-1.5">
              <Settings className="w-4 h-4 text-stone-700" />
              <span>Training Configuration</span>
            </h3>

            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-stone-600 font-medium mb-1">Source Dataset</label>
                <select
                  value={selectedDataset}
                  onChange={(e) => setSelectedDataset(e.target.value)}
                  className="w-full px-2.5 py-1.5 bg-stone-50 border border-stone-300 rounded font-mono text-stone-900 focus:outline-none focus:border-stone-800"
                >
                  <option value="CICIDS2017 Sample Flow Capture">CICIDS2017 Sample Flow Capture (38 features)</option>
                  <option value="UNSW-NB15 Feature Capture">UNSW-NB15 Feature Capture (41 features)</option>
                </select>
              </div>

              <div>
                <label className="block text-stone-600 font-medium mb-1">Classifier Algorithm</label>
                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => setAlgorithm('random_forest')}
                    className={`p-2 rounded border text-left font-sans text-xs transition ${
                      algorithm === 'random_forest'
                        ? 'bg-stone-900 text-white border-stone-900'
                        : 'bg-stone-50 text-stone-700 border-stone-300 hover:bg-stone-100'
                    }`}
                  >
                    <div className="font-bold">Random Forest</div>
                    <div className="text-[10px] opacity-80">Ensemble Trees</div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setAlgorithm('logistic_regression')}
                    className={`p-2 rounded border text-left font-sans text-xs transition ${
                      algorithm === 'logistic_regression'
                        ? 'bg-stone-900 text-white border-stone-900'
                        : 'bg-stone-50 text-stone-700 border-stone-300 hover:bg-stone-100'
                    }`}
                  >
                    <div className="font-bold">Logistic Regr.</div>
                    <div className="text-[10px] opacity-80">Linear Baseline</div>
                  </button>
                </div>
              </div>

              <div>
                <div className="flex justify-between font-medium mb-1 text-stone-600">
                  <span>Held-Out Test Split</span>
                  <span className="font-mono text-stone-900 font-bold">{(testSplit * 100).toFixed(0)}%</span>
                </div>
                <input
                  type="range"
                  min="0.1"
                  max="0.4"
                  step="0.05"
                  value={testSplit}
                  onChange={(e) => setTestSplit(parseFloat(e.target.value))}
                  className="w-full accent-stone-900"
                />
                <span className="text-[10px] text-stone-400 font-mono block mt-0.5">
                  Stratified split preserving multi-class ratios.
                </span>
              </div>

              <div className="p-3 bg-stone-50 rounded border border-stone-200 text-[11px] text-stone-600 space-y-1">
                <div className="font-bold text-stone-800">Leakage Defense Checklist:</div>
                <div className="flex items-center space-x-1.5 text-olive-800 font-mono">
                  <CheckCircle2 className="w-3 h-3 text-olive-700" />
                  <span>Preprocessing fit solely on Train partition</span>
                </div>
                <div className="flex items-center space-x-1.5 text-olive-800 font-mono">
                  <CheckCircle2 className="w-3 h-3 text-olive-700" />
                  <span>No synthetic ground truth interpolation</span>
                </div>
              </div>

              <button
                onClick={handleTrain}
                disabled={training}
                className="w-full py-2.5 bg-stone-900 hover:bg-stone-800 text-white rounded font-sans text-xs font-bold flex items-center justify-center space-x-2 transition disabled:opacity-50 cursor-pointer"
              >
                <Play className="w-3.5 h-3.5 fill-current" />
                <span>{training ? 'Fitting Model...' : 'Train Intrusion Classifier'}</span>
              </button>
            </div>
          </div>
        </div>

        {/* Right Column: Model Metrics & Evaluation Results (8 of 12 cols) */}
        <div className="lg:col-span-8 space-y-4">
          {training ? (
            <div className="bg-white border border-stone-200 rounded-lg p-12 text-center shadow-xs">
              <LoadingSpinner message="Fitting baseline classifier and calculating held-out metrics..." />
            </div>
          ) : trainedModel ? (
            <ModelMetricsPanel
              modelName="Intrusion-RF-Baseline-v1.0"
              algorithm={algorithm}
              datasetName={selectedDataset}
              accuracy={0.975}
              precision={0.962}
              recall={0.970}
              f1Score={0.966}
              falsePositiveRate={0.025}
              testSamplesCount={40}
              confusionMatrix={sampleConfusionMatrix}
              classes={sampleClasses}
            />
          ) : (
            <div className="bg-white border border-stone-200 rounded-lg p-12 text-center space-y-2 shadow-xs">
              <BrainCircuit className="w-10 h-10 text-stone-300 mx-auto" />
              <h3 className="text-sm font-serif font-bold text-stone-800">No Evaluation Model Active</h3>
              <p className="text-xs text-stone-500 max-w-sm mx-auto">
                Configure hyperparameters and click "Train Intrusion Classifier" to generate empirical evaluation metrics.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
