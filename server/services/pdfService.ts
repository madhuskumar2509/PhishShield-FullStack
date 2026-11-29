import PDFDocument from 'pdfkit';
import { UrlScanRecord } from '../db/repository.ts';

export function generateScanPdfBuffer(scan: UrlScanRecord): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 48, size: 'A4' });
    const chunks: Buffer[] = [];
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    // Header
    doc.fillColor('#0F172A').fontSize(20).font('Helvetica-Bold').text('PhishShield Security Assessment Report');
    doc.moveDown(0.3);
    doc
      .fillColor('#475569')
      .fontSize(10)
      .font('Helvetica')
      .text(`Report ID: ${scan._id}   |   Generated: ${new Date().toISOString()}   |   Scan Timestamp: ${scan.createdAt}`);
    doc.moveDown(0.8);
    doc.moveTo(48, doc.y).lineTo(547, doc.y).strokeColor('#CBD5E1').stroke();
    doc.moveDown(0.8);

    // Target & Verdict
    doc.fillColor('#0F172A').fontSize(12).font('Helvetica-Bold').text('Target URL');
    doc.fillColor('#1E293B').fontSize(10).font('Courier').text(scan.url);
    doc.moveDown(0.6);

    doc
      .fillColor('#0F172A')
      .fontSize(12)
      .font('Helvetica-Bold')
      .text(`Risk Score: ${scan.riskScore}/100   (${scan.classification.toUpperCase()})`);
    doc
      .fillColor('#475569')
      .fontSize(10)
      .font('Helvetica')
      .text(
        `Hostname: ${scan.hostname}   |   Root Domain: ${scan.rootDomain}   |   Scan Mode: ${scan.scanMode}`
      );
    doc.moveDown(0.8);

    // Explanation
    doc.fillColor('#0F172A').fontSize(12).font('Helvetica-Bold').text('Security Analyst Assessment');
    doc.fillColor('#334155').fontSize(10).font('Helvetica').text(scan.explanation.summary);
    doc.moveDown(0.6);

    // ML Prediction
    doc.fillColor('#0F172A').fontSize(12).font('Helvetica-Bold').text('Machine Learning Classification');
    const gbPct =
      typeof scan.mlPrediction.gradientBoostingProbability === 'number'
        ? ` | Gradient Boosting: ${Math.round(scan.mlPrediction.gradientBoostingProbability * 100)}%`
        : '';
    const confPct =
      typeof scan.mlPrediction.confidence === 'number'
        ? ` | Confidence: ${Math.round(scan.mlPrediction.confidence * 100)}%`
        : '';
    doc
      .fillColor('#334155')
      .fontSize(10)
      .font('Helvetica')
      .text(
        `Model Version: ${scan.mlPrediction.modelVersion} (${scan.mlPrediction.selectedModel || 'randomForest'}) | Random Forest: ${Math.round(
          scan.mlPrediction.randomForestProbability * 100
        )}% | Logistic Regression: ${Math.round(
          scan.mlPrediction.logisticRegressionProbability * 100
        )}%${gbPct}${confPct}`
      );
    doc.moveDown(0.6);

    // BrandGuard
    if (scan.brandImpersonation.suspectedBrand) {
      doc.fillColor('#0F172A').fontSize(12).font('Helvetica-Bold').text('BrandGuard Impersonation Check');
      doc
        .fillColor('#334155')
        .fontSize(10)
        .font('Helvetica')
        .text(
          `Brand Reference: ${scan.brandImpersonation.suspectedBrand} (${scan.brandImpersonation.officialDomain}) | Status: ${scan.brandImpersonation.status} | Similarity: ${Math.round(
            scan.brandImpersonation.similarityScore * 100
          )}%`
        );
      doc.moveDown(0.6);
    }

    // Indicators
    doc.fillColor('#0F172A').fontSize(12).font('Helvetica-Bold').text('Detected Risk Indicators');
    if (scan.indicators.length === 0) {
      doc.fillColor('#334155').fontSize(10).font('Helvetica').text('No elevated risk indicators triggered.');
    } else {
      for (const ind of scan.indicators) {
        doc
          .fillColor('#1E293B')
          .fontSize(10)
          .font('Helvetica-Bold')
          .text(`• [${ind.severity.toUpperCase()}] ${ind.label}`);
        doc.fillColor('#475569').fontSize(9.5).font('Helvetica').text(`  ${ind.detail}`);
      }
    }
    doc.moveDown(0.6);

    // External Reputation
    doc.fillColor('#0F172A').fontSize(12).font('Helvetica-Bold').text('External Threat Reputation');
    doc
      .fillColor('#334155')
      .fontSize(10)
      .font('Helvetica')
      .text(
        `Provider: ${scan.reputation.provider} | Status: ${scan.reputation.status} | Malicious: ${scan.reputation.maliciousCount} | Suspicious: ${scan.reputation.suspiciousCount}`
      );
    doc.fillColor('#475569').fontSize(9.5).text(scan.reputation.note);
    doc.moveDown(0.6);

    // Recommendations
    doc.fillColor('#0F172A').fontSize(12).font('Helvetica-Bold').text('Recommended Protective Actions');
    for (const rec of scan.explanation.recommendations) {
      doc.fillColor('#334155').fontSize(10).font('Helvetica').text(`• ${rec}`);
    }
    doc.moveDown(0.8);

    // Limitations footer
    doc.moveTo(48, doc.y).lineTo(547, doc.y).strokeColor('#CBD5E1').stroke();
    doc.moveDown(0.5);
    doc
      .fillColor('#64748B')
      .fontSize(8.5)
      .font('Helvetica')
      .text(
        'Methodology & Limitations: PhishShield evaluates lexical URL structure, homograph risk, brand similarity, machine learning classification, and optional external threat feeds without executing untrusted webpage scripts. URL analysis alone cannot guarantee merchant legitimacy or safety against newly compromised legitimate domains.'
      );

    doc.end();
  });
}
