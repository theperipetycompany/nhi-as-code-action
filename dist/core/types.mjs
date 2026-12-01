/**
 * @nhi-as-code/core — Canonical domain types, plan limits, and schema versions.
 * Zero external dependencies. Runs identically on Node 22 and Cloudflare Workers.
 *
 * SECURITY INVARIANT:
 * Every inventory type in this file is STRICTLY METADATA-ONLY.
 * Raw secrets, access tokens, private keys, or credential values are NEVER modeled
 * or stored in `NhiRecord`, `WorkflowFinding`, `BlastRadiusReport`, or `EvidenceBundle`.
 */

export const SCHEMA_VERSIONS = {
  inventorySnapshot: 'nhi.snapshot.v1',
  blastRadiusReport: 'nhi.blast-radius.v1',
  evidenceBundle: 'nhi.evidence.v1',
  vantaEvidence: 'nhi.vanta-evidence.v1',
  drataEvidence: 'nhi.drata-evidence.v1',
  policyConfig: 'nhi.policy.v1',
  auditEntry: 'nhi.audit.v1',
  agenticCiAttestation: 'nhi.agentic-ci-attestation.v1',
}         ;

                                                            

                        
            
             
                
            
            
               
                      
                  

export const ALL_PROVIDERS                        = [
  'github',
  'aws_iam',
  'cloudflare',
  'stripe',
  'openai',
  'anthropic',
  'google_workspace',
  'ci_workflow',
]         ;

                     
                        
                             
                             
                       
                      
                        
                  
                   
                          
                    
                           
                           
                    
                            
                       
                            
                                
                        
                             

export const ALL_NHI_KINDS                     = [
  'github_pat_classic',
  'github_pat_fine_grained',
  'github_app_installation',
  'github_deploy_key',
  'github_oauth_app',
  'aws_iam_access_key',
  'aws_iam_role',
  'aws_oidc_role',
  'cloudflare_api_token',
  'stripe_api_key',
  'stripe_restricted_key',
  'stripe_webhook_secret',
  'openai_api_key',
  'openai_service_account',
  'anthropic_api_key',
  'google_service_account',
  'google_service_account_key',
  'google_oauth_grant',
  'ci_workflow_secret_ref',
]         ;

                                                                              

                                                                     

                                                                       

                                                               

                             
                       
                       
                         
                      
                       
                           
                           
                       
                            

                             
              
                      
                    
                          
                     
                           

/**
 * Strictly metadata-only Non-Human Identity record.
 * NEVER contains raw tokens, secret keys, or private PEM material.
 */
                            
                      
                         
                                
                         
                                                                              
                                   
                                                                                                  
                                
                                                                                       
                              
                               
                                
                                
                               
                                                                                                    
                                
                                                                                       
                                               
                                
                                 
                                          
                                     
                             
                               
                                  
                              
                                      
                                                                          
 

                                  
                      
                          
                              
                                
                            
                        
                         
                               
                                                                           
                                   
                                   
                                            
                              
                                  
 

                               
                                 
                                 
                                         
                                              
                                              
                                            
                                         
                                      
                                            
                                               
 

export const DEFAULT_POLICY_CONFIG               = {
  maxKeyAgeDays: 90,
  maxUnusedDays: 60,
  requirePinnedActions: true,
  forbidStaticCloudKeysInCi: true,
  forbidWriteAllPermissions: true,
  forbidWildcardOidcTrust: true,
  requireRotationProof: false,
  maxAdminStaticKeys: 0,
  exemptRuleIds: [],
  offboardedOwners: [],
}         ;

                                
                      
                          
                              
                                     
                                
                              
                                 
                         
                               
                                   
                                            
                               
                                                 
 

                                  
                                
                                   
                                  
                                 
                                
                                        
 

                                    
                                                                   
                         
                               
                                                                                                       
                                    
                                                                                           
                                
                            
                                   
                                 
                                   
                                  
                                   
                                 
                                       
                                             
                                                              
                                                         
                                              
                                       
 

                                                                          

                            
                        
                                   
                           
                               
 

                                 
                      
                                                                                             
                         
                           
                                       
                                       
                                                   
                                                      
 

                                                        

                                              
                                                        
                             
                               
                                 
                           
                                                
 

                                       
                                                                      
                         
                               
                               
                                
                                
                                                                                                
                                                 
                                     
                                            
 

                                  
                                                                
                            
                         
                           
                               
                               
                             
                                                                                          
                         
                                         
                                     
                                                            
                                                       
                                   
                                     
                                    
                                              
                                           
    
 

                                 
                                                                
                            
                         
                           
                               
                               
                             
                         
                                
                                   
                                    
 

                                             
                                                               
                              
                                
                                                
                               
                            
                           
                                
                                  
                           
                                  
                                     
    
                     
                                      
                                  
                              
                                     
                                    
                                   
                                         
    
                                                            
 

                                             
                                                               
                              
                               
                                           
                                                                               
                             
                                           
                                   
                         
                           
                                      
                                  
                              
                                     
                                          
                                      
    
                                              
 

                                                                        

                            
                          
                               
                                   
                               
                                   
                                 
                                
                                 
                               
                                             
                                          
                                     
                                         
                                   
                                     
 

export const PLAN_LIMITS                                        = {
  free: {
    tier: 'free',
    displayName: 'Free OSS',
    priceMonthlyUsd: 0,
    maxRepositories: 1,
    maxIdentities: 25,
    maxProviders: 2,
    retentionDays: 30,
    maxRemediationPrsPerMonth: 0,
    signedEvidenceBundles: false,
    vantaDrataExport: false,
    offboardingPlaybooks: false,
    customPolicies: false,
    publicTrustBadge: true,
  },
  starter: {
    tier: 'starter',
    displayName: 'Starter',
    priceMonthlyUsd: 49,
    maxRepositories: 5,
    maxIdentities: 75,
    maxProviders: 4,
    retentionDays: 60,
    maxRemediationPrsPerMonth: 10,
    signedEvidenceBundles: true,
    vantaDrataExport: false,
    offboardingPlaybooks: false,
    customPolicies: false,
    publicTrustBadge: true,
  },
  team: {
    tier: 'team',
    displayName: 'Team',
    priceMonthlyUsd: 249,
    maxRepositories: 15,
    maxIdentities: 250,
    maxProviders: 6,
    retentionDays: 90,
    maxRemediationPrsPerMonth: 25,
    signedEvidenceBundles: true,
    vantaDrataExport: false,
    offboardingPlaybooks: true,
    customPolicies: false,
    publicTrustBadge: true,
  },
  growth: {
    tier: 'growth',
    displayName: 'Growth',
    priceMonthlyUsd: 599,
    maxRepositories: 75,
    maxIdentities: 1500,
    maxProviders: 8,
    retentionDays: 365,
    maxRemediationPrsPerMonth: 150,
    signedEvidenceBundles: true,
    vantaDrataExport: true,
    offboardingPlaybooks: true,
    customPolicies: true,
    publicTrustBadge: true,
  },
  scale: {
    tier: 'scale',
    displayName: 'Scale',
    priceMonthlyUsd: 1299,
    maxRepositories: -1,
    maxIdentities: 10000,
    maxProviders: 8,
    retentionDays: 730,
    maxRemediationPrsPerMonth: -1,
    signedEvidenceBundles: true,
    vantaDrataExport: true,
    offboardingPlaybooks: true,
    customPolicies: true,
    publicTrustBadge: true,
  },
}         ;
