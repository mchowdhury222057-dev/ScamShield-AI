import { Link } from 'react-router-dom';
import { EmptyState } from '../components/ui/primitives';

export default function NotFoundPage() {
  return (
    <div className="card">
      <EmptyState
        title="Page not found"
        description="The page you are looking for does not exist or you do not have access to it."
        action={
          <Link to="/" className="font-medium text-primary hover:underline">
            Back to the scanner
          </Link>
        }
      />
    </div>
  );
}
