import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import { GoogleGenAI, Type } from '@google/genai';
import { analyzeHeuristics } from './src/lib/heuristicEngine.js';
import { SAMPLE_CASES } from './src/data/sampleCases.js';
import { ThreatAnalysisResult, AnalysisType, SecurityLevel } from './src/types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json({ limit: '1mb' }));

  // Initialize Gemini AI client server-side
  let ai: GoogleGenAI | null = null;
  if (process.env.GEMINI_API_KEY) {
    ai = new GoogleGenAI({
      apiKey: process.env.GEMINI_API_KEY,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build'
        }
      }
    });
  }

  // API Route: Health check
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      hasGeminiApiKey: !!process.env.GEMINI_API_KEY,
      serverTime: new Date().toISOString()
    });
  });

  // API Route: Get Sample Cases
  app.get('/api/samples', (_req, res) => {
    res.json(SAMPLE_CASES);
  });

  // API Route: Deep Threat Analysis
  app.post('/api/analyze', async (req, res) => {
    try {
      const { type, content } = req.body as { type: AnalysisType; content: string };

      if (!content || typeof content !== 'string' || content.trim().length === 0) {
        return res.status(400).json({ error: 'Content is required for analysis.' });
      }

      const inputType: AnalysisType = type === 'email' ? 'email' : 'url';
      const cleanInput = content.trim();

      // Step 1: Run static rule-based heuristic analysis
      const heuristicResult = analyzeHeuristics(inputType, cleanInput);

      let result: ThreatAnalysisResult;

      // Step 2: Perform AI analysis with Gemini 3.6 Flash if API key is present
      if (ai) {
        try {
          const aiResponse = await ai.models.generateContent({
            model: 'gemini-3.6-flash',
            contents: `You are an expert Cybersecurity Threat Intelligence Specialist. Analyze the provided ${inputType.toUpperCase()} for phishing indicators, social engineering tactics, domain spoofing, and malicious intent.
            
Target ${inputType.toUpperCase()} input:
"""
${cleanInput}
"""

Rule-Based Heuristic Findings Context:
- Static Calculated Risk Score: ${heuristicResult.calculatedScore}/100
- Suggested Classification: ${heuristicResult.suggestedClassification}
- Flagged Indicators: ${heuristicResult.threatHighlights.join('; ') || 'None'}
- Detected Impersonated Brand: ${heuristicResult.detectedBrand || 'None'}

Please provide a deep risk evaluation, social engineering tactic breakdown, and recommended defense actions.`,
            config: {
              systemInstruction: `Analyze inputs rigorously for phishing risks. Distinguish between genuine emails/URLs and subtle phishing scams (typosquatting, BEC, urgency, credential harvesting). Be precise and actionable.`,
              responseMimeType: 'application/json',
              responseSchema: {
                type: Type.OBJECT,
                properties: {
                  classification: {
                    type: Type.STRING,
                    description: 'Final security classification: SAFE, SUSPICIOUS, or PHISHING'
                  },
                  riskScore: {
                    type: Type.INTEGER,
                    description: 'Threat risk score from 0 (completely safe) to 100 (critical phishing attack)'
                  },
                  confidence: {
                    type: Type.INTEGER,
                    description: 'Confidence score percentage from 0 to 100'
                  },
                  summary: {
                    type: Type.STRING,
                    description: 'Concise 2-3 sentence executive summary of the security verdict'
                  },
                  targetBrandImpersonated: {
                    type: Type.STRING,
                    description: 'Name of brand being spoofed or impersonated, if any'
                  },
                  threatOverview: {
                    type: Type.STRING,
                    description: 'Detailed technical explanation of potential hazards or safety markers'
                  },
                  suspiciousPhrasesOrPatterns: {
                    type: Type.ARRAY,
                    items: { type: Type.STRING },
                    description: 'Specific phrases, domain typos, or parameters flagged as deceptive'
                  },
                  domainAnalysis: {
                    type: Type.STRING,
                    description: 'Evaluation of the domain name, TLD, SSL status, or email sender domain'
                  },
                  intentAssessment: {
                    type: Type.STRING,
                    description: 'Likely attacker goal (e.g., credential theft, wire transfer fraud, malware delivery)'
                  },
                  socialEngineeringTechniques: {
                    type: Type.ARRAY,
                    items: {
                      type: Type.OBJECT,
                      properties: {
                        name: { type: Type.STRING },
                        description: { type: Type.STRING },
                        detectedInInput: { type: Type.STRING },
                        riskImpact: { type: Type.STRING, description: 'low, medium, or high' }
                      },
                      required: ['name', 'description', 'detectedInInput', 'riskImpact']
                    },
                    description: 'Social engineering psychological triggers detected'
                  },
                  mitigationSteps: {
                    type: Type.ARRAY,
                    items: {
                      type: Type.OBJECT,
                      properties: {
                        step: { type: Type.STRING },
                        description: { type: Type.STRING },
                        urgency: { type: Type.STRING, description: 'info, warning, or critical' }
                      },
                      required: ['step', 'description', 'urgency']
                    },
                    description: 'Recommended actions for the user to safeguard themselves'
                  }
                },
                required: [
                  'classification',
                  'riskScore',
                  'confidence',
                  'summary',
                  'threatOverview',
                  'suspiciousPhrasesOrPatterns',
                  'domainAnalysis',
                  'intentAssessment',
                  'socialEngineeringTechniques',
                  'mitigationSteps'
                ]
              }
            }
          });

          const rawText = aiResponse.text;
          if (rawText) {
            const parsed = JSON.parse(rawText.trim());

            // Normalize classification
            let validClass: SecurityLevel = 'SAFE';
            if (parsed.classification === 'PHISHING' || parsed.classification === 'SUSPICIOUS') {
              validClass = parsed.classification;
            } else if (parsed.riskScore >= 50) {
              validClass = 'PHISHING';
            } else if (parsed.riskScore >= 25) {
              validClass = 'SUSPICIOUS';
            }

            result = {
              id: `scan-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`,
              type: inputType,
              input: cleanInput,
              timestamp: new Date().toISOString(),
              classification: validClass,
              riskScore: Math.min(100, Math.max(0, parsed.riskScore || heuristicResult.calculatedScore)),
              confidence: parsed.confidence || 90,
              summary: parsed.summary || 'Security analysis complete.',
              targetBrandImpersonated: parsed.targetBrandImpersonated || heuristicResult.detectedBrand,
              heuristicSignals: heuristicResult.heuristicSignals,
              socialEngineeringTechniques: parsed.socialEngineeringTechniques || [],
              aiDeepInsights: {
                threatOverview: parsed.threatOverview || 'No additional threat overview.',
                suspiciousPhrasesOrPatterns: parsed.suspiciousPhrasesOrPatterns || [],
                domainAnalysis: parsed.domainAnalysis || 'Domain analysis complete.',
                intentAssessment: parsed.intentAssessment || 'Standard informational intent.'
              },
              mitigationSteps: parsed.mitigationSteps || []
            };

            return res.json(result);
          }
        } catch (aiErr) {
          console.error('Gemini AI analysis error, falling back to heuristic engine:', aiErr);
        }
      }

      // Step 3: Fallback response if AI is unavailable or fails
      const defaultMitigation: ThreatAnalysisResult['mitigationSteps'] = heuristicResult.suggestedClassification === 'SAFE'
        ? [
            { step: 'Proceed with standard caution', description: 'No immediate high-risk threat indicators found.', urgency: 'info' }
          ]
        : [
            { step: 'Do NOT click links or enter credentials', description: 'This entry exhibits multiple known phishing signals.', urgency: 'critical' },
            { step: 'Verify official domain', description: 'Always open your browser directly and navigate to official bookmarked domain addresses.', urgency: 'warning' },
            { step: 'Report to IT / Security', description: 'Forward suspicious communications to your company or provider security team.', urgency: 'warning' }
          ];

      result = {
        id: `scan-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`,
        type: inputType,
        input: cleanInput,
        timestamp: new Date().toISOString(),
        classification: heuristicResult.suggestedClassification,
        riskScore: heuristicResult.calculatedScore,
        confidence: 85,
        summary: heuristicResult.suggestedClassification === 'SAFE'
          ? 'No significant phishing indicators or domain anomalies were detected.'
          : `High risk detected. Triggered ${heuristicResult.heuristicSignals.filter(s => !s.passed).length} heuristic security flags.`,
        targetBrandImpersonated: heuristicResult.detectedBrand,
        heuristicSignals: heuristicResult.heuristicSignals,
        socialEngineeringTechniques: heuristicResult.calculatedScore >= 30 ? [
          {
            name: 'Urgency & Brand Impersonation',
            description: 'Manipulates trust by imitating known services or pressuring quick user response.',
            detectedInInput: heuristicResult.threatHighlights.join('; ') || 'Keywords / domain anomalies',
            riskImpact: 'high'
          }
        ] : [],
        aiDeepInsights: {
          threatOverview: `Rule-based static engine evaluation. Score: ${heuristicResult.calculatedScore}/100.`,
          suspiciousPhrasesOrPatterns: heuristicResult.threatHighlights,
          domainAnalysis: inputType === 'url' ? 'Analyzed URL structure, TLD reputation, and protocol security.' : 'Analyzed email body indicators, urgency phrases, and embedded links.',
          intentAssessment: heuristicResult.suggestedClassification === 'SAFE' ? 'Legitimate user navigation' : 'Potential credential harvesting or fraud attempt'
        },
        mitigationSteps: defaultMitigation
      };

      return res.json(result);
    } catch (err) {
      console.error('API Error /api/analyze:', err);
      res.status(500).json({ error: 'An error occurred during phishing analysis.' });
    }
  });

  // Serve Vite in development
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa'
    });
    app.use(vite.middlewares);
  } else {
    // Serve static dist in production
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Phishing Detection System running at http://localhost:${PORT}`);
  });
}

startServer();
