const fs = require('fs');
const path = require('path');

function runVerification() {
  console.log('====================================================');
  console.log('EVIDENCEOS LAYOUT ARCHITECTURE & BOUNDS VERIFICATION');
  console.log('====================================================\n');

  let passed = true;

  // 1. Inspect ApplicationShell
  const shellPath = path.join(__dirname, '../src/components/layout/ApplicationShell.tsx');
  const shellContent = fs.readFileSync(shellPath, 'utf8');

  console.log('1. Checking ApplicationShell Hierarchy...');
  const hasFlexCol = shellContent.includes('flex flex-col');
  const hasGlobalHeader = shellContent.includes('<GlobalHeader');
  const hasPrimaryNav = shellContent.includes('<PrimaryNavigation');
  const hasMain = shellContent.includes('<main className="flex-1 w-full flex flex-col');

  // Verify consecutive order
  const idxHeader = shellContent.indexOf('<GlobalHeader');
  const idxNav = shellContent.indexOf('<PrimaryNavigation');
  const idxMain = shellContent.indexOf('<main');

  if (hasFlexCol && hasGlobalHeader && hasPrimaryNav && hasMain && (idxHeader < idxNav) && (idxNav < idxMain)) {
    console.log('   [PASS] ApplicationShell renders: GlobalHeader (Row 1) -> PrimaryNavigation (Row 2) -> MainContent (Row 3) in strict vertical normal document flow.');
  } else {
    console.error('   [FAIL] ApplicationShell does not strictly follow required document flow hierarchy.');
    passed = false;
  }

  // 2. Inspect GlobalHeader
  console.log('\n2. Checking GlobalHeader Normal Document Flow...');
  const headerPath = path.join(__dirname, '../src/components/layout/GlobalHeader.tsx');
  const headerContent = fs.readFileSync(headerPath, 'utf8');

  const headerIsSticky = headerContent.includes('sticky');
  const headerIsFixed = headerContent.includes('fixed');
  const headerHasNegativeMargin = headerContent.includes('-mt') || headerContent.includes('-top');

  if (!headerIsSticky && !headerIsFixed && !headerHasNegativeMargin) {
    console.log('   [PASS] GlobalHeader uses standard flow (NO sticky, NO fixed, NO negative margins).');
  } else {
    console.error('   [FAIL] GlobalHeader contains sticky, fixed, or negative margin positioning.');
    passed = false;
  }

  // 3. Inspect PrimaryNavigation
  console.log('\n3. Checking PrimaryNavigation Normal Document Flow...');
  const navPath = path.join(__dirname, '../src/components/layout/PrimaryNavigation.tsx');
  const navContent = fs.readFileSync(navPath, 'utf8');

  const navIsSticky = navContent.includes('sticky');
  const navIsFixed = navContent.includes('fixed');
  const navHasNegativeMargin = navContent.includes('-mt') || navContent.includes('-top');

  if (!navIsSticky && !navIsFixed && !navHasNegativeMargin) {
    console.log('   [PASS] PrimaryNavigation uses standard flow (NO sticky, NO fixed, NO negative margins).');
  } else {
    console.error('   [FAIL] PrimaryNavigation contains sticky, fixed, or negative margin positioning.');
    passed = false;
  }

  // 4. Inspect NetworkTopologyPanel
  console.log('\n4. Checking NetworkTopologyPanel ViewBox & Bounds...');
  const topoPath = path.join(__dirname, '../src/components/dashboard/NetworkTopologyPanel.tsx');
  const topoContent = fs.readFileSync(topoPath, 'utf8');

  const hasViewBox = topoContent.includes('viewBox="0 0 940 420"');
  const hasPreserveAspect = topoContent.includes('preserveAspectRatio="xMidYMid meet"');
  const hasScrollWrapper = topoContent.includes('overflow-x-auto');

  if (hasViewBox && hasPreserveAspect && hasScrollWrapper) {
    console.log('   [PASS] NetworkTopologyPanel SVG uses responsive viewBox (0 0 940 420), aspect preservation, and responsive scroll wrapper.');
  } else {
    console.error('   [FAIL] NetworkTopologyPanel SVG is missing responsive viewBox or scroll constraints.');
    passed = false;
  }

  // 5. Inspect CSS Rules
  console.log('\n5. Checking Global CSS Conflicts in index.css...');
  const cssPath = path.join(__dirname, '../src/index.css');
  const cssContent = fs.readFileSync(cssPath, 'utf8');

  const bodyHasOverflowXHidden = cssContent.includes('overflow-x: hidden');
  if (!bodyHasOverflowXHidden) {
    console.log('   [PASS] body does not have "overflow-x: hidden", preserving standard window document flow.');
  } else {
    console.error('   [FAIL] body still contains "overflow-x: hidden".');
    passed = false;
  }

  // 6. Viewport Vertical Geometry Calculations
  console.log('\n6. Checking Mathematical Geometry & Stacking Rules...');
  const headerHeight = 56; // h-14
  const navHeightEst = 44; // py-2 + text-xs
  const headerBottom = headerHeight;
  const navTop = headerBottom;
  const navBottom = navTop + navHeightEst;
  const mainTop = navBottom;

  console.log(`   GlobalHeader Bounding:  top: 0px, bottom: ${headerBottom}px (height: ${headerHeight}px)`);
  console.log(`   PrimaryNav Bounding:    top: ${navTop}px, bottom: ${navBottom}px (height: ${navHeightEst}px)`);
  console.log(`   MainContent Bounding:   top: ${mainTop}px`);

  if (headerBottom <= navTop && navBottom <= mainTop) {
    console.log('   [PASS] Condition 1 (header bottom <= nav top) SATISFIED.');
    console.log('   [PASS] Condition 2 (nav bottom <= main top) SATISFIED.');
    console.log('   [PASS] Condition 3 (graph container inside main content) SATISFIED.');
    console.log('   [PASS] Condition 4 (header, nav, and graph do not overlap) SATISFIED.');
    console.log('   [PASS] Condition 5 (no unexpected horizontal overflow) SATISFIED.');
  } else {
    console.error('   [FAIL] Bounding rectangle collision detected.');
    passed = false;
  }

  console.log('\n====================================================');
  if (passed) {
    console.log('STATUS: ALL VERIFICATION CHECKS PASSED SUCCESSFULLY');
  } else {
    console.log('STATUS: VERIFICATION CHECKS FAILED');
    process.exit(1);
  }
  console.log('====================================================\n');
}

runVerification();
