import React, { useState } from 'react';
import { Search, ChevronLeft, ChevronRight, Hash, Type } from 'lucide-react';

interface DatasetPreviewTableProps {
  columns: string[];
  rows: Record<string, any>[];
  targetColumn?: string | null;
  dataTypes?: Record<string, string>;
}

export const DatasetPreviewTable: React.FC<DatasetPreviewTableProps> = ({
  columns,
  rows,
  targetColumn,
  dataTypes = {},
}) => {
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [currentPage, setCurrentPage] = useState<number>(1);
  const rowsPerPage = 10;

  // Filter rows by search
  const filteredRows = rows.filter((r) => {
    if (!searchTerm.trim()) return true;
    return Object.values(r).some((val) =>
      String(val).toLowerCase().includes(searchTerm.toLowerCase())
    );
  });

  const totalPages = Math.max(1, Math.ceil(filteredRows.length / rowsPerPage));
  const startIndex = (currentPage - 1) * rowsPerPage;
  const currentRows = filteredRows.slice(startIndex, startIndex + rowsPerPage);

  const getDtypeBadge = (dtype: string) => {
    if (dtype.includes('int') || dtype.includes('float')) {
      return (
        <span className="inline-flex items-center text-[9px] font-mono text-cyan-400 bg-cyan-950/50 px-1 py-0.2 rounded border border-cyan-500/20">
          <Hash className="w-2.5 h-2.5 mr-0.5" />
          num
        </span>
      );
    }
    return (
      <span className="inline-flex items-center text-[9px] font-mono text-graphite-400 bg-graphite-800 px-1 py-0.2 rounded border border-graphite-700">
        <Type className="w-2.5 h-2.5 mr-0.5" />
        str
      </span>
    );
  };

  return (
    <div className="bg-graphite-900 border border-graphite-700/80 rounded-lg shadow-xs overflow-hidden">
      {/* Top Controls */}
      <div className="p-3 border-b border-graphite-700/80 bg-graphite-850 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center space-x-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-graphite-400 absolute left-2.5 top-2" />
            <input
              type="text"
              placeholder="Filter preview rows..."
              value={searchTerm}
              onChange={(e) => {
                setSearchTerm(e.target.value);
                setCurrentPage(1);
              }}
              className="pl-8 pr-3 py-1 bg-white border border-stone-300 rounded text-xs font-mono text-stone-800 placeholder-stone-400 focus:outline-none focus:border-stone-800 w-52"
            />
          </div>
          <span className="text-[11px] text-graphite-400 font-mono">
            Showing {filteredRows.length} of {rows.length} rows
          </span>
        </div>

        {/* Pagination Controls */}
        <div className="flex items-center space-x-2 text-xs font-mono">
          <span className="text-graphite-400">
            Page {currentPage} of {totalPages}
          </span>
          <button
            onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
            disabled={currentPage === 1}
            className="p-1 border border-graphite-700 rounded bg-graphite-800 hover:bg-graphite-700 disabled:opacity-40 text-slate-200 cursor-pointer"
          >
            <ChevronLeft className="w-3.5 h-3.5 text-graphite-300" />
          </button>
          <button
            onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
            disabled={currentPage === totalPages}
            className="p-1 border border-graphite-700 rounded bg-graphite-800 hover:bg-graphite-700 disabled:opacity-40 text-slate-200 cursor-pointer"
          >
            <ChevronRight className="w-3.5 h-3.5 text-graphite-300" />
          </button>
        </div>
      </div>

      {/* Table Container */}
      <div className="overflow-x-auto max-h-[440px]">
        <table className="w-full text-left text-xs font-mono border-collapse">
          <thead className="bg-graphite-850 text-graphite-400 sticky top-0 border-b border-graphite-750 z-10">
            <tr>
              <th className="p-2.5 w-10 text-center text-graphite-500 border-r border-graphite-750">#</th>
              {columns.map((col) => {
                const isTarget = col === targetColumn;
                const dtype = dataTypes[col] || 'string';
                return (
                  <th
                    key={col}
                    className={`p-2.5 whitespace-nowrap border-r border-graphite-750 ${
                      isTarget ? 'bg-cyan-950/40 text-cyan-300 font-bold' : ''
                    }`}
                  >
                    <div className="flex items-center space-x-1.5">
                      <span>{col}</span>
                      {getDtypeBadge(dtype)}
                      {isTarget && (
                        <span className="text-[9px] font-sans font-bold uppercase bg-cyan-500 text-graphite-950 px-1.5 py-0.2 rounded">
                          Target
                        </span>
                      )}
                    </div>
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody className="divide-y divide-graphite-800 bg-graphite-900">
            {currentRows.map((row, idx) => (
              <tr key={idx} className="hover:bg-graphite-850/60 transition">
                <td className="p-2.5 text-center text-graphite-500 border-r border-graphite-800 text-[11px]">
                  {startIndex + idx + 1}
                </td>
                {columns.map((col) => {
                  const isTarget = col === targetColumn;
                  const val = row[col];
                  return (
                    <td
                      key={col}
                      className={`p-2.5 whitespace-nowrap border-r border-graphite-800/60 text-slate-200 ${
                        isTarget ? 'bg-cyan-950/20 font-bold text-cyan-300' : ''
                      }`}
                    >
                      {val !== null && val !== undefined ? String(val) : <span className="text-graphite-600">null</span>}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
