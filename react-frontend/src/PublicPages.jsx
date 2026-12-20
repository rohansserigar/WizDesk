import { Link } from "react-router-dom";

export function About() {
  return (
    <div className="footer-page">
        <div className="footer-container">
            <div className="footer-header">
                <h1>About WizDesk</h1>
                <p>Revolutionizing team collaboration and task management</p>
            </div>

            <div className="content-section">
                <h2>Our Story</h2>
                <p>Founded in 2025, WizDesk emerged from a simple observation: teams were struggling with inefficient task management systems that hindered productivity rather than enhancing it. We set out to create a platform that would truly understand and address the needs of modern teams.</p>

                <p>Today, WizDesk serves thousands of teams worldwide, helping them streamline their workflows, enhance collaboration, and achieve their goals more efficiently than ever before.</p>
            </div>

            <div className="content-section">
                <h2>Our Mission</h2>
                <p>To empower teams of all sizes with intuitive, powerful, and accessible task management tools that foster collaboration, transparency, and productivity. We believe that when teams work smarter, they achieve greater things.</p>
            </div>

            <div className="content-section">
                <h2>Why Choose WizDesk?</h2>
                <div className="features-grid">
                    <div className="feature-card">
                        <div className="feature-icon">
                            <i aria-hidden="true" className="fas fa-bolt"></i>
                        </div>
                        <h3>Lightning Fast</h3>
                        <p>Experience blazing-fast performance with our optimized platform designed for speed and efficiency.</p>
                    </div>

                    <div className="feature-card">
                        <div className="feature-icon">
                            <i aria-hidden="true" className="fas fa-shield-alt"></i>
                        </div>
                        <h3>Secure & Reliable</h3>
                        <p>Your data's security is our top priority with enterprise-grade security measures in place.</p>
                    </div>

                    <div className="feature-card">
                        <div className="feature-icon">
                            <i aria-hidden="true" className="fas fa-users"></i>
                        </div>
                        <h3>Team-Focused</h3>
                        <p>Built specifically for team collaboration with features that enhance communication and coordination.</p>
                    </div>
                </div>
            </div>

            <div className="content-section">
                <h2>Our Values</h2>
                <p><strong>Innovation:</strong> We continuously evolve our platform to incorporate the latest technologies and best practices.</p>
                <p><strong>Simplicity:</strong> We believe powerful tools should be easy to use and accessible to everyone.</p>
                <p><strong>Transparency:</strong> We're open about our processes and committed to building trust with our users.</p>
                <p><strong>Community:</strong> We listen to our users and build features that address real-world challenges.</p>
            </div>

            <div className="back-home">
                <Link to="/" className="back-btn">
                    <i aria-hidden="true" className="fas fa-arrow-left"></i> Back to Home
                </Link>
            </div>
        </div>
    </div>
  );
}

export function Features() {
  return (
    <div className="footer-page">
        <div className="footer-container">
            <div className="footer-header">
                <h1>WizDesk Features</h1>
                <p>Discover the powerful features that make WizDesk the ultimate task management solution</p>
            </div>

            <div className="content-section">
                <h2>Core Features</h2>
                <div className="features-grid">
                    <div className="feature-card">
                        <div className="feature-icon">
                            <i aria-hidden="true" className="fas fa-tasks"></i>
                        </div>
                        <h3>Smart Task Management</h3>
                        <p>Create, assign, and track tasks with intuitive subtasks and progress tracking.</p>
                    </div>

                    <div className="feature-card">
                        <div className="feature-icon">
                            <i aria-hidden="true" className="fas fa-users-cog"></i>
                        </div>
                        <h3>Team Collaboration</h3>
                        <p>Seamless team coordination with member management and approval workflows.</p>
                    </div>

                    <div className="feature-card">
                        <div className="feature-icon">
                            <i aria-hidden="true" className="fas fa-chart-line"></i>
                        </div>
                        <h3>Performance Analytics</h3>
                        <p>Comprehensive insights into team performance and productivity metrics.</p>
                    </div>
                </div>
            </div>

            <div className="content-section">
                <h2>Advanced Features</h2>
                <div className="features-grid">
                    <div className="feature-card">
                        <div className="feature-icon">
                            <i aria-hidden="true" className="fas fa-project-diagram"></i>
                        </div>
                        <h3>Project Organization</h3>
                        <p>Organize tasks into projects with customizable workflows and deadlines.</p>
                    </div>

                    <div className="feature-card">
                        <div className="feature-icon">
                            <i aria-hidden="true" className="fas fa-bell"></i>
                        </div>
                        <h3>Smart Notifications</h3>
                        <p>Real-time notifications for task updates, deadlines, and team activities.</p>
                    </div>

                    <div className="feature-card">
                        <div className="feature-icon">
                            <i aria-hidden="true" className="fas fa-mobile-alt"></i>
                        </div>
                        <h3>Mobile Responsive</h3>
                        <p>Access your tasks and team from any device with our responsive design.</p>
                    </div>
                </div>
            </div>

            <div className="content-section">
                <h2>Security & Administration</h2>
                <div className="features-grid">
                    <div className="feature-card">
                        <div className="feature-icon">
                            <i aria-hidden="true" className="fas fa-shield-alt"></i>
                        </div>
                        <h3>Role-Based Access</h3>
                        <p>Control team access with leader and member roles and permissions.</p>
                    </div>

                    <div className="feature-card">
                        <div className="feature-icon">
                            <i aria-hidden="true" className="fas fa-database"></i>
                        </div>
                        <h3>Data Protection</h3>
                        <p>Enterprise-grade security with encrypted data and regular backups.</p>
                    </div>

                    <div className="feature-card">
                        <div className="feature-icon">
                            <i aria-hidden="true" className="fas fa-sync-alt"></i>
                        </div>
                        <h3>Real-time Updates</h3>
                        <p>Instant synchronization across all devices for seamless collaboration.</p>
                    </div>
                </div>
            </div>

            <div className="back-home">
                <Link to="/" className="back-btn">
                    <i aria-hidden="true" className="fas fa-arrow-left"></i> Back to Home
                </Link>
            </div>
        </div>
    </div>
  );
}

export function Pricing() {
  return (
    <div className="footer-page">
        <div className="footer-container">
            <div className="footer-header">
                <h1>Simple, Transparent Pricing</h1>
                <p>Get started with WizDesk today. No credit card required.</p>
            </div>

            <div className="content-section">
                <h2>Choose Your Plan</h2>
                <p>We believe powerful task management should be accessible to everyone. That's why we offer our complete feature set for free.</p>

                <div className="pricing-cards">
                    <div className="pricing-card free">
                        <div className="price-badge">MOST POPULAR</div>
                        <h3>Free Forever</h3>
                        <div className="price-amount">$0</div>
                        <div className="price-period">forever</div>

                        <ul className="features-list">
                            <li>Unlimited Tasks & Subtasks</li>
                            <li>Up to 50 Team Members</li>
                            <li>Advanced Task Management</li>
                            <li>Performance Analytics</li>
                            <li>Real-time Collaboration</li>
                            <li>Mobile Responsive Design</li>
                            <li>Email Support</li>
                            <li>Security & Data Protection</li>
                        </ul>

                        <Link to="/" className="back-btn" style={{ display: "inline-flex" }}>
                            Get Started Free
                        </Link>
                    </div>
                </div>
            </div>

            <div className="content-section">
                <h2>Why We're Free</h2>
                <p>At WizDesk, we're committed to making team collaboration accessible to everyone. We believe that cost shouldn't be a barrier to effective task management and team productivity.</p>

                <p><strong>Our Promise:</strong> We'll always offer a powerful free version because we believe in empowering teams of all sizes to work smarter and achieve more together.</p>
            </div>

            <div className="content-section">
                <h2>Frequently Asked Questions</h2>
                <p><strong>Is it really free forever?</strong><br />
                Yes! Our core features will always be free. We're committed to keeping WizDesk accessible.</p>

                <p><strong>Are there any hidden costs?</strong><br />
                No hidden costs. What you see is what you get - powerful task management completely free.</p>

                <p><strong>Can I upgrade later?</strong><br />
                Currently, we offer all features for free. If we introduce premium features in the future, existing users will have special transition options.</p>
            </div>

            <div className="back-home">
                <Link to="/" className="back-btn">
                    <i aria-hidden="true" className="fas fa-arrow-left"></i> Back to Home
                </Link>
            </div>
        </div>
    </div>
  );
}

export function Contact() {
  return (
    <div className="footer-page">
        <div className="footer-container">
            <div className="footer-header">
                <h1>Get In Touch</h1>
                <p>We'd love to hear from you. Send us a message and we'll respond as soon as possible.</p>
            </div>



            <div className="content-section">
                <h2>Other Ways to Reach Us</h2>
                <div className="contact-info">
                    <div className="contact-item">
                        <div className="contact-icon">
                            <i aria-hidden="true" className="fas fa-envelope"></i>
                        </div>
                        <h3>Email Us</h3>
                        <p>wizdeskofficial@gmail.com</p>
                        <p>We typically respond within 24 hours</p>
                    </div>

                    <div className="contact-item">
                        <div className="contact-icon">
                            <i aria-hidden="true" className="fas fa-clock"></i>
                        </div>
                        <h3>Response Time</h3>
                        <p>24-48 Hours</p>
                        <p>During business days</p>
                    </div>

                    <div className="contact-item">
                        <div className="contact-icon">
                            <i aria-hidden="true" className="fas fa-headset"></i>
                        </div>
                        <h3>Support</h3>
                        <p>Help & Documentation</p>
                        <p>Comprehensive guides and tutorials</p>
                    </div>
                </div>
            </div>

            <div className="content-section">
                <h2>What Happens Next?</h2>
                <p><strong>1. We'll Acknowledge Your Message</strong><br />
                You'll receive an automatic confirmation that we've received your message.</p>

                <p><strong>2. We'll Review Your Request</strong><br />
                Our team will carefully read your message and understand your needs.</p>

                <p><strong>3. We'll Get Back to You</strong><br />
                We'll respond with answers, solutions, or next steps within 24-48 hours.</p>
            </div>

            <div className="back-home">
                <Link to="/" className="back-btn">
                    <i aria-hidden="true" className="fas fa-arrow-left"></i> Back to Home
                </Link>
            </div>
        </div>
    </div>
  );
}

export function Privacy() {
  return (
    <div className="footer-page">
        <div className="footer-container">
            <div className="footer-header">
                <h1>Privacy Policy</h1>
                <p>How we protect and handle your data</p>
            </div>

            <div className="last-updated">
                Last Updated: January 2025
            </div>

            <div className="content-section">
                <h2>Introduction</h2>
                <p>Welcome to WizDesk. We are committed to protecting your privacy and ensuring the security of your personal information. This Privacy Policy explains how we collect, use, disclose, and safeguard your information when you use our task management platform.</p>

                <div className="highlight-box">
                    <p><strong>Important:</strong> By using WizDesk, you agree to the collection and use of information in accordance with this policy.</p>
                </div>
            </div>

            <div className="content-section">
                <h2>Information We Collect</h2>

                <h3>Personal Information</h3>
                <ul>
                    <li><strong>Account Information:</strong> Name, email address, password, team role</li>
                    <li><strong>Team Data:</strong> Team name, team code, member information</li>
                    <li><strong>Profile Information:</strong> Optional profile details you choose to provide</li>
                </ul>

                <h3>Usage Information</h3>
                <ul>
                    <li><strong>Task Data:</strong> Tasks, subtasks, assignments, progress, and deadlines</li>
                    <li><strong>Team Activity:</strong> Member interactions, task assignments, completion rates</li>
                    <li><strong>Technical Data:</strong> IP address, browser type, device information, usage patterns</li>
                </ul>
            </div>

            <div className="content-section">
                <h2>How We Use Your Information</h2>
                <ul>
                    <li>Provide and maintain our task management services</li>
                    <li>Process team member approvals and manage team workflows</li>
                    <li>Send important notifications about task updates and team activities</li>
                    <li>Improve our platform and develop new features</li>
                    <li>Monitor usage patterns and platform performance</li>
                    <li>Prevent fraud, abuse, and security issues</li>
                </ul>
            </div>

            <div className="content-section">
                <h2>Data Retention & Auto-Deletion</h2>

                <div className="warning-box">
                    <h3>⚠️ Important: Team Auto-Deletion Policy</h3>
                    <p>To maintain system performance and data hygiene, teams that show <strong>no activity for 365 consecutive days</strong> will be automatically deleted from our system.</p>
                </div>

                <h3>What constitutes "activity"?</h3>
                <ul>
                    <li>User logins to the platform</li>
                    <li>Task creation, updates, or completion</li>
                    <li>Team member additions or approvals</li>
                    <li>Any team-related actions within the platform</li>
                </ul>

                <h3>What happens when a team is deleted?</h3>
                <ul>
                    <li>All team data including tasks, subtasks, and member associations are permanently removed</li>
                    <li>Team members' accounts are preserved but their team association is removed</li>
                    <li>Team leaders can create new teams or join existing ones</li>
                    <li>No backup or recovery is available after auto-deletion</li>
                </ul>

                <h3>How to prevent auto-deletion?</h3>
                <p>Simply log in and perform any team-related activity at least once every 365 days. We'll send reminder emails before deletion occurs.</p>
            </div>

            <div className="content-section">
                <h2>Data Sharing & Disclosure</h2>
                <p>We do not sell, trade, or rent your personal information to third parties. We may share information only in these circumstances:</p>

                <ul>
                    <li><strong>Service Providers:</strong> With trusted partners who help us operate our platform</li>
                    <li><strong>Legal Requirements:</strong> When required by law or to protect our rights</li>
                    <li><strong>Business Transfers:</strong> In connection with a merger or acquisition</li>
                    <li><strong>Team Collaboration:</strong> Within your team as necessary for the service to function</li>
                </ul>
            </div>

            <div className="content-section">
                <h2>Data Security</h2>
                <p>We implement appropriate technical and organizational security measures to protect your data, including:</p>

                <ul>
                    <li>Encryption of data in transit and at rest</li>
                    <li>Regular security assessments and updates</li>
                    <li>Access controls and authentication mechanisms</li>
                    <li>Secure data center infrastructure</li>
                </ul>
            </div>

            <div className="content-section">
                <h2>Your Rights</h2>
                <p>You have the right to:</p>

                <ul>
                    <li>Access and download your personal data</li>
                    <li>Correct inaccurate information</li>
                    <li>Request deletion of your account and data</li>
                    <li>Export your team data</li>
                    <li>Opt-out of promotional communications</li>
                </ul>
            </div>

            <div className="content-section">
                <h2>Contact Us</h2>
                <p>If you have any questions about this Privacy Policy or our data practices, please contact us at:</p>
                <p><strong>Email:</strong> wizdeskofficial@gmail.com</p>
            </div>

            <div className="back-home">
                <Link to="/" className="back-btn">
                    <i aria-hidden="true" className="fas fa-arrow-left"></i> Back to Home
                </Link>
            </div>
        </div>
    </div>
  );
}

export function Terms() {
  return (
    <div className="footer-page">
        <div className="footer-container">
            <div className="footer-header">
                <h1>Terms of Service</h1>
                <p>Rules and guidelines for using WizDesk</p>
            </div>

            <div className="last-updated">
                Last Updated: January 2025
            </div>

            <div className="acceptance-box">
                <p><strong>By accessing or using WizDesk, you agree to be bound by these Terms of Service.</strong> If you disagree with any part of the terms, you may not access our service.</p>
            </div>

            <div className="content-section">
                <h2>1. Account Terms</h2>

                <h3>Eligibility</h3>
                <ul>
                    <li>You must be at least 13 years old to use WizDesk</li>
                    <li>You must provide accurate and complete registration information</li>
                    <li>You are responsible for maintaining the security of your account</li>
                    <li>You are responsible for all activities that occur under your account</li>
                </ul>

                <h3>Team Leadership</h3>
                <ul>
                    <li>Team leaders are responsible for team management and member approvals</li>
                    <li>Leaders must ensure team activities comply with these terms</li>
                    <li>Leaders have administrative control over their team's data</li>
                </ul>
            </div>

            <div className="content-section">
                <h2>2. Service Description</h2>
                <p>WizDesk provides a task management platform that enables teams to:</p>

                <ul>
                    <li>Create and manage tasks with subtasks</li>
                    <li>Assign tasks to team members</li>
                    <li>Track progress and completion</li>
                    <li>Collaborate on team projects</li>
                    <li>Monitor team performance</li>
                </ul>

                <p><strong>Free Service:</strong> WizDesk is currently offered free of charge. We reserve the right to introduce premium features in the future with appropriate notice.</p>
            </div>

            <div className="content-section">
                <h2>3. Data Management & Auto-Deletion</h2>

                <div className="warning-box">
                    <h3>🚨 Critical: Inactive Team Deletion Policy</h3>
                    <p>To optimize system resources and maintain data quality, teams that remain <strong>inactive for 365 days</strong> will be automatically and permanently deleted.</p>
                </div>

                <h3>Definition of Inactivity</h3>
                <p>A team is considered inactive when no team-related activities occur for 365 consecutive days, including:</p>
                <ul>
                    <li>No user logins from team members</li>
                    <li>No task creation, updates, or completions</li>
                    <li>No team member additions or management actions</li>
                    <li>No administrative activities by team leaders</li>
                </ul>

                <h3>Deletion Process</h3>
                <ul>
                    <li><strong>30-day warning:</strong> We'll send email notifications before deletion</li>
                    <li><strong>Complete removal:</strong> All team data, tasks, and member associations are permanently deleted</li>
                    <li><strong>No recovery:</strong> Once deleted, team data cannot be recovered</li>
                    <li><strong>Member accounts:</strong> Individual user accounts remain active but lose team association</li>
                </ul>

                <h3>Preventing Deletion</h3>
                <p>To keep your team active, simply log in and perform any team-related activity at least once per year. Regular usage ensures your data remains preserved.</p>
            </div>

            <div className="content-section">
                <h2>4. User Responsibilities</h2>

                <h3>Acceptable Use</h3>
                <p>You agree not to:</p>
                <ul>
                    <li>Use the service for any illegal purpose</li>
                    <li>Upload malicious code or viruses</li>
                    <li>Attempt to gain unauthorized access to other teams' data</li>
                    <li>Harass, abuse, or harm other users</li>
                    <li>Impersonate any person or entity</li>
                    <li>Interfere with the service's operation</li>
                </ul>

                <h3>Content Responsibility</h3>
                <p>You are solely responsible for:</p>
                <ul>
                    <li>All content you create, upload, or share on WizDesk</li>
                    <li>Ensuring you have rights to any content you upload</li>
                    <li>Backing up important team data regularly</li>
                </ul>
            </div>

            <div className="content-section">
                <h2>5. Intellectual Property</h2>

                <h3>Our Rights</h3>
                <p>WizDesk and its original content, features, and functionality are owned by WizDesk and are protected by international copyright, trademark, and other intellectual property laws.</p>

                <h3>Your Rights</h3>
                <p>You retain all rights to the content you create and store on WizDesk. By using our service, you grant us a license to store, display, and process your content solely for providing the service.</p>
            </div>

            <div className="content-section">
                <h2>6. Termination</h2>
                <p>We may terminate or suspend your account immediately, without prior notice, for conduct that we believe:</p>

                <ul>
                    <li>Violates these Terms of Service</li>
                    <li>Creates risk or possible legal exposure for us</li>
                    <li>Otherwise violates the law</li>
                </ul>

                <p>Upon termination, your right to use WizDesk will immediately cease.</p>
            </div>

            <div className="content-section">
                <h2>7. Disclaimer of Warranties</h2>
                <p>WizDesk is provided "as is" without any warranties, expressed or implied. We do not guarantee that:</p>

                <ul>
                    <li>The service will meet your specific requirements</li>
                    <li>The service will be uninterrupted, timely, or error-free</li>
                    <li>Results from using the service will be accurate or reliable</li>
                </ul>
            </div>

            <div className="content-section">
                <h2>8. Limitation of Liability</h2>
                <p>To the fullest extent permitted by law, WizDesk shall not be liable for any indirect, incidental, special, consequential, or punitive damages resulting from:</p>

                <ul>
                    <li>Your use or inability to use the service</li>
                    <li>Any conduct or content of any third party</li>
                    <li>Unauthorized access to or alteration of your data</li>
                    <li>Automatic deletion of inactive teams as described in Section 3</li>
                </ul>
            </div>

            <div className="content-section">
                <h2>9. Changes to Terms</h2>
                <p>We reserve the right to modify these terms at any time. We will provide notice of significant changes through:</p>

                <ul>
                    <li>Email notifications to registered users</li>
                    <li>Notices within the WizDesk platform</li>
                    <li>Updates to this terms of service page</li>
                </ul>

                <p>Continued use of WizDesk after changes constitutes acceptance of the new terms.</p>
            </div>

            <div className="content-section">
                <h2>10. Contact Information</h2>
                <p>If you have any questions about these Terms of Service, please contact us at:</p>
                <p><strong>Email:</strong> wizdeskofficial@gmail.com</p>
            </div>

            <div className="back-home">
                <Link to="/" className="back-btn">
                    <i aria-hidden="true" className="fas fa-arrow-left"></i> Back to Home
                </Link>
            </div>
        </div>
    </div>
  );
}
